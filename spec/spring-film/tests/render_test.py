import sys,subprocess,tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'skills/spring-film-render/scripts'))
from render import render,DEFAULT,validate_srt
def reject(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("expected refusal")
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    target=d/"test.mp4"
    reject(lambda:render(d,target))
    for i,color in enumerate(["red","green","blue","orange","pink","purple","white"],1):
        subprocess.run(["ffmpeg","-v","error","-f","lavfi","-i",f"color=c={color}:s=320x180:r=30:d={5 if i!=7 else 7}","-threads","2","-c:v","libx264",str(d/f"{i:02d}.mp4")],check=True)
    bad=d/"bad.srt"
    bad.write_text(DEFAULT.read_text(encoding="utf-8-sig").replace("29,950","31,000"),encoding="utf8")
    reject(lambda:validate_srt(bad))
    clip=d/"07.mp4"
    stored=clip.read_bytes()
    clip.write_bytes((d/"01.mp4").read_bytes())
    reject(lambda:render(d,target))
    clip.write_bytes(stored)
    one=d/'01.mp4'
    one.rename(d/'hold.mp4')
    clip.rename(one)
    (d/'hold.mp4').rename(clip)
    reject(lambda:render(d,target))
    one.rename(d/'hold.mp4')
    clip.rename(one)
    (d/'hold.mp4').rename(clip)
    assert not target.exists()
    print(render(d,target))
    reject(lambda:render(d,target))
    music=d/"tone.wav"
    subprocess.run(["ffmpeg","-v","error","-f","lavfi","-i","sine=f=440:d=3",str(music)],check=True)
    print(render(d,d/"tall.mp4","9:16",music,hd=True))
    print("PASS horizontal, vertical, missing, duplicate, short, invalid SRT, overwrite")
