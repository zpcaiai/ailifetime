"""Local, trusted, ordered clips -> constant-frame-rate 30 s MP4. Python 3.10+."""
import argparse, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path

FPS = 24
LENGTHS = (96,)*6 + (144,)
DEFAULT = Path("spring.srt")

def run(*args, cwd=None):
    return subprocess.run(args, check=True, cwd=cwd, stdout=subprocess.PIPE, timeout=600).stdout

def probe(path):
    return json.loads(run("ffprobe","-v","error","-show_streams","-show_format","-of","json",str(path)))

def digest(path):
    with path.open('rb') as handle:
        hasher = hashlib.sha256()
        for block in iter(lambda: handle.read(1024*1024), b''):
            hasher.update(block)
    return hasher.hexdigest()

def validate_srt(path):
    data = path.read_text(encoding='utf-8-sig').strip()
    blocks = data.split('\n\n')
    if len(blocks)!=7:
        raise ValueError("SRT needs 7 cues")
    for i, block in enumerate(blocks):
        lines=block.splitlines()
        if len(lines) not in (3,4) or lines[0]!=str(i+1) or any(not s.strip() or len(s)>24 or any(ch in s for ch in '{}<>\\') for s in lines[2:]):
            raise ValueError("invalid plain text cue")
        match=re.fullmatch(r"00:00:(\d\d),(\d{3}) --> 00:00:(\d\d),(\d{3})",lines[1])
        if not match:
            raise ValueError("invalid timestamps")
        a,b,c,d=map(int,match.groups())
        if not 4000*i<=1000*a+b<1000*c+d<=4000*i+1000*LENGTHS[i]//FPS:
            raise ValueError("cue crosses cut")
    return data+'\n'

def verify(path, w, h):
    metadata=probe(path)
    streams=metadata["streams"]
    if len(streams)!=2 or [x["codec_type"] for x in streams]!=["video","audio"]:
        raise ValueError("expected one video and one audio track")
    v,a=streams
    if (v["codec_name"], v["pix_fmt"], v["width"],v["height"],v["avg_frame_rate"],int(v["nb_frames"]))!=("h264","yuv420p",w,h,"24/1",720):
        raise ValueError(("video profile mismatch",v["avg_frame_rate"],v["nb_frames"],v["duration"]))
    if (a["codec_name"],a["sample_rate"],a["channels"])!=("aac","48000",2):
        raise ValueError("audio profile mismatch")
    if any(abs(float(x["duration"])-30)>0.042 for x in (v,a,metadata["format"])):
        raise ValueError("duration mismatch")
    run("ffmpeg","-v","error","-xerror","-nostdin","-i",str(path),"-map","0:v","-map","0:a","-f","null","-")

def select_cjk_font(wd):
    out = run("fc-list",":lang=zh","family").decode("utf8",errors="ignore")
    if not out.strip():
        raise ValueError("install a CJK font such as Noto Sans CJK SC")
    families = {part.strip() for line in out.splitlines() for part in line.split(",") if part.strip()}
    if "Noto Sans CJK SC" in families:
        return "Noto Sans CJK SC", ""
    fonts_dir = wd / "fonts"
    macos_candidates = [
        (Path("/System/Library/Fonts/STHeiti Medium.ttc"), "Heiti SC"),
        (Path("/System/Library/Fonts/Supplemental/Arial Unicode.ttf"), "Arial Unicode MS"),
        (Path("/System/Library/Fonts/PingFang.ttc"), "PingFang SC"),
    ]
    chosen = None
    for src, fam in macos_candidates:
        if src.is_file():
            fonts_dir.mkdir(exist_ok=True)
            dst = fonts_dir / src.name
            if not dst.exists():
                os.symlink(src, dst)
            if chosen is None:
                chosen = fam
    if chosen:
        return chosen, ":fontsdir=fonts"
    for candidate in ("PingFang SC","Heiti SC","STHeiti","Songti SC","Arial Unicode MS"):
        if candidate in families:
            return candidate, ""
    return sorted(families)[0], ""

def render(folder, target, aspect="16:9", music=None, srt=DEFAULT, hd=False):
    folder,target=folder.resolve(),target.absolute()
    if target.exists() or target.suffix.lower()!='.mp4':
        raise ValueError("use a new .mp4 output path")
    if aspect not in ("16:9","9:16"):
        raise ValueError("aspect")
    w,h=(1920,1080) if hd else (1280,720)
    if aspect=="9:16":
        w,h=h,w
    captions=validate_srt(srt)
    clips=[folder/f"{i:02d}.mp4" for i in range(1,8)]
    if not all(c.is_file() and not c.is_symlink() for c in clips):
        raise ValueError("need 01.mp4 through 07.mp4")
    hashes=[digest(c) for c in clips]
    if len(set(hashes))!=7:
        raise ValueError("duplicate clip bytes")
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        wd=Path(tmp)
        cjk_font, fontsdir_opt = select_cjk_font(wd)
        (wd/"captions.srt").write_text(captions,encoding="utf8")
        args=["ffmpeg","-nostdin","-v","error","-xerror","-filter_complex_threads","2"]
        filters=[]
        for i,(clip,n) in enumerate(zip(clips,LENGTHS)):
            v=next(s for s in probe(clip)["streams"] if s["codec_type"]=="video")
            if v["width"]*v["height"]>4096*4096 or float(v["duration"])+.001<n/FPS:
                raise ValueError(f"clip {i+1} too short or oversized")
            args.extend(["-threads","2","-i",str(clip)])
            filters.append(f"[{i}:v:0]setpts=PTS-STARTPTS,fps=24,trim=end_frame={n},setpts=N/(24*TB),scale={w}:{h}:force_original_aspect_ratio=decrease:force_divisible_by=2,pad={w}:{h}:(ow-iw)/2:(oh-ih)/2,setsar=1,format=yuv420p[v{i}]")
        if music:
            args.extend(["-i",str(music.resolve())])
        else:
            args.extend(["-f","lavfi","-i","anullsrc=r=48000:cl=stereo:d=30"])
        style=f"FontName={cjk_font},FontSize=14,Outline=1,Shadow=0,MarginV=22"
        filters.append("".join(f"[v{i}]" for i in range(7))+
            f"concat=n=7:v=1:a=0,settb=1/24,setpts=N,subtitles=captions.srt{fontsdir_opt}:force_style='{style}',"+
            f"drawtext=font='{cjk_font}':text='AI 生成':fontsize={min(w,h)//32}:x=30:y=26:fontcolor=white:box=1:boxcolor=black@0.55:boxborderw=7[out]")
        filters.append("[7:a:0]asetpts=PTS-STARTPTS,aresample=48000,apad,atrim=end_sample=1440000,afade=t=out:st=29:d=1[a]")
        args.extend(["-filter_complex",";".join(filters),"-map","[out]","-map","[a]","-map_metadata","-1","-c:v","libx264","-threads","4","-preset","veryfast","-crf","18","-pix_fmt","yuv420p","-r","24","-fps_mode","cfr","-c:a","aac","-ar","48000","-ac","2","-movflags","+faststart","result.mp4"])
        run(*args,cwd=tmp)
        result=wd/"result.mp4"
        verify(result,w,h)
        if [digest(c) for c in clips]!=hashes:
            raise ValueError("input changed")
        # Atomic, no-clobber publication on the same filesystem.
        os.link(result,target)
        return {"sha256":digest(target),"inputs":hashes,"dimensions":[w,h],"frames":720,
                "fps":24,"seconds":30,"audio":"music" if music else "silence","visualReview":"NOT_RUN"}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("target",type=Path)
    p.add_argument("--aspect",choices=["16:9","9:16"],default="16:9")
    p.add_argument("--music",type=Path)
    p.add_argument("--srt",type=Path,default=DEFAULT)
    p.add_argument("--hd",action="store_true",help="1080p instead of 720p")
    print(json.dumps(render(**vars(p.parse_args()))))
