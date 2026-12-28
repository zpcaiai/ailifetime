"""Single-operator, loopback-only studio. Run python studio.py from this directory."""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading

from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from PIL import Image, ImageOps
from starlette.middleware.trustedhost import TrustedHostMiddleware

from render import render, validate_srt

HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1] / "apps/wechat-mini/miniprogram/pages/spring-film/storyboard.js"
MAX = 10 * 1024 * 1024
ORIGIN = "http://127.0.0.1:8765"
PROJECT = os.getenv("GOOGLE_CLOUD_PROJECT", "")
IMAGE = os.getenv("SPRING_IMAGE_MODEL", "gemini-2.5-flash-image")
VIDEO = os.getenv("SPRING_VIDEO_MODEL", "veo-3.1-generate-001")
DURATION = [4, 4, 4, 4, 4, 4, 6]
STEPS = list("ABCD") + [f"F{i}" for i in (2, 5, 7, 1, 3, 4, 6)] + [f"{i:02d}" for i in range(1, 8)]
ROOT = Path.home() / ".ailifetime" / "spring-film"
LOCK = threading.Lock()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])


def storyboard(vertical, motif, greeting):
    # Use the same trusted WeChat CommonJS module as the mini-program's VM tests.
    script = """
const scope = { module: { exports: {} } };
require("node:vm").runInNewContext(require("node:fs").readFileSync(process.argv[1], "utf8"), scope);
const {createPlan,subtitles} = scope.module.exports;
const [vertical,motif,wish] = JSON.parse(require("node:fs").readFileSync(0,"utf8"));
console.log(JSON.stringify({...createPlan(Number(vertical),motif),srt:subtitles(wish)}));
"""
    data = subprocess.check_output(["node", "-e", script, str(BOARD)], timeout=10,
                                   input=json.dumps([vertical, motif, greeting]).encode())
    plan = json.loads(data)
    if [s["time"] for s in plan["shots"]] != [f"{4*i}–{4*i+d} 秒" for i,d in enumerate(DURATION)]:
        raise ValueError("wrong storyboard version")
    return plan


def clean_image(data):
    with Image.open(io.BytesIO(data), formats=["JPEG", "PNG"]) as im:
        if min(im.size) < 512 or im.width * im.height > 25000000 or getattr(im, "is_animated", False):
            raise ValueError("dimensions")
        image = ImageOps.exif_transpose(im).convert("RGB")
        image.thumbnail((2048, 2048))
        buf = io.BytesIO()
        image.save(buf, format="JPEG", quality=94)
        return buf.getvalue()


def encoded(path):
    return base64.b64encode(path.read_bytes()).decode("ascii")


class Vertex:
    def __init__(self):
        import google.auth
        from google.auth.transport.requests import Request as AuthRequest
        if not all(re.fullmatch(r"[a-zA-Z0-9_.-]+", value) for value in (PROJECT, IMAGE, VIDEO)):
            raise ValueError("configuration")
        credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        credentials.refresh(AuthRequest())
        self.headers = {"Authorization": "Bearer " + credentials.token}

    def send(self, action, payload):
        image = action == "generateContent"
        location, model = ("global", IMAGE) if image else ("us-central1", VIDEO)
        host = "aiplatform.googleapis.com" if image else location + "-aiplatform.googleapis.com"
        url = f"https://{host}/v1/projects/{PROJECT}/locations/{location}/publishers/google/models/{model}:{action}"
        # No implicit retries or redirects for a paid request.
        response = httpx.post(url, headers=self.headers, json=payload, timeout=240, follow_redirects=False)
        response.raise_for_status()
        return response.json()

    def image(self, prompt, refs, aspect):
        parts = [{"inlineData": {"mimeType": "image/jpeg", "data": encoded(p)}} for p in refs]
        parts.append({"text": prompt})
        data = self.send("generateContent", {
            "contents": [{"role": "user", "parts": parts}],
            "generationConfig": {"responseModalities": ["TEXT","IMAGE"], "candidateCount": 1,
                                 "imageConfig": {"aspectRatio": aspect}}})
        images = [p["inlineData"]["data"] for p in data["candidates"][0]["content"]["parts"]
                  if p.get("inlineData", {}).get("mimeType") in ("image/png","image/jpeg")]
        if len(images) != 1:
            raise ValueError("no single image")
        return base64.b64decode(images[0], validate=True)

    def start(self, frame, prompt, seconds, aspect):
        data = self.send("predictLongRunning", {
            "instances": [{"prompt": prompt, "image": {"bytesBase64Encoded": encoded(frame), "mimeType":"image/jpeg"}}],
            "parameters": {"aspectRatio": aspect, "durationSeconds": seconds, "sampleCount": 1,
                           "resolution":"720p", "generateAudio":False, "personGeneration":"allow_adult"}})
        if not data.get("name"):
            raise ValueError("missing operation")
        return data["name"]

    def poll(self, name):
        data = self.send("fetchPredictOperation", {"operationName": name})
        if data.get("error"):
            raise ValueError("operation failed")
        if not data.get("done"):
            return None
        video, = data["response"]["videos"]
        return base64.b64decode(video["bytesBase64Encoded"], validate=True)


def write(path, content):
    tmp = path.with_suffix(path.suffix + ".partial")
    tmp.write_bytes(content)
    os.replace(tmp, path)


def asset(folder, step):
    return folder / (step + (".mp4" if step.isdigit() else ".jpg"))


def configure(folder, source, aspect, motif, greeting):
    if aspect not in ("16:9", "9:16") or motif not in (0, 1, 2) or len(greeting)>20:
        raise ValueError("settings")
    photo = clean_image(source)
    board = storyboard(aspect=="9:16", motif, greeting)
    settings = {"models":[PROJECT,IMAGE,VIDEO], "aspect":aspect, "board":board,
                "sourceDigest":hashlib.sha256(photo).hexdigest()}
    if folder.exists():
        if json.loads((folder/"job.json").read_text()) != settings:
            raise HTTPException(409, "同一任务的照片、配置或脚本已变化。请先核对原任务。")
        return
    folder.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
        stage = Path(temp)/"job"
        stage.mkdir(mode=0o700)
        (stage/"spring.srt").write_text(board["srt"], encoding="utf8")
        validate_srt(stage/"spring.srt")
        (stage/"photo.jpg").write_bytes(photo)
        (stage/"job.json").write_text(json.dumps(settings))
        stage.rename(folder)


def status(folder):
    count = next((i for i,k in enumerate(STEPS) if not asset(folder,k).exists()),len(STEPS))
    return {"count":count, "next":STEPS[count] if count<len(STEPS) else "MP4",
            "done":(folder/"final.mp4").exists(), "id":folder.name}


def advance(folder, provider, review):
    state = status(folder)
    if state["count"] > 0:
        (folder/"photo.jpg").unlink(missing_ok=True)
    if state["done"]:
        return state
    job = json.loads((folder/"job.json").read_text())
    if job["models"] != [PROJECT,IMAGE,VIDEO]:
        raise HTTPException(409,"模型配置已变化，已暂停。")
    aspect, board, step = job["aspect"], job["board"], state["next"]
    if state["count"]>=4 and not review:
        raise HTTPException(409,"请确认四张定妆图后继续。")
    if step=="MP4":
        render(folder,folder/"final.mp4",aspect,srt=folder/"spring.srt")
        return status(folder)
    ticket = folder/(step+".operation")
    intent = folder/(step+".intent")
    target = asset(folder,step)
    if ticket.exists():
        clip = provider.poll(ticket.read_text())
        if clip is not None:
            if len(clip)<12 or clip[4:8]!=b"ftyp":
                raise ValueError("expected mp4")
            write(target,clip)
    else:
        # Exclusive creation protects an ambiguous POST even after a process crash.
        try:
            intent.touch(exist_ok=False)
        except FileExistsError:
            raise HTTPException(409,"上次提交结果不明。请先向供应商核账，系统不会再次付费提交。")
        if step.isdigit():
            i = int(step)
            prompt = board["shots"][i-1]["prompts"][1]["text"]
            name = provider.start(asset(folder,f"F{i}"),prompt,DURATION[i-1],aspect)
            write(ticket,name.encode())
        else:
            if step in "ABCD":
                refs = {"A":["photo"],"B":[],"C":["A","B"],"D":["C"]}[step]
                prompt = board["sheets"]["ABCD".index(step)]["text"]
            else:
                refs = ["D","C"] if step=="F7" else ["C","A","B"]
                prompt = board["shots"][int(step[1])-1]["prompts"][0]["text"]
            data = provider.image(prompt,[asset(folder,k) for k in refs],aspect)
            write(target,clean_image(data))
            if step=="A":
                (folder/"photo.jpg").unlink(missing_ok=True)
    return status(folder)


@app.middleware("http")
async def local_only(request: Request, call_next):
    if request.method=="POST" and (request.headers.get("origin")!=ORIGIN or
                                    request.headers.get("x-film")!="spring30"):
        return JSONResponse({"detail":"请在本地页面操作。"},status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="no-referrer"
    return response


@app.get("/")
def home():
    return FileResponse(HERE/"index.html")


def directory(job):
    if not re.fullmatch("[0-9a-f]{32}",job):
        raise HTTPException(400,"任务编号无效")
    return ROOT/job


@app.post("/job/{job}")
async def create(job:str, request:Request, aspect:str, motif:int, consent:bool):
    from starlette.concurrency import run_in_threadpool
    folder = directory(job)
    if not consent or not PROJECT:
        raise HTTPException(400,"需先配置 Google Cloud 项目并确认授权。")
    if not all(shutil.which(tool) for tool in ("ffmpeg","ffprobe","fc-list","node")):
        raise HTTPException(503,"需要安装 FFmpeg、ffprobe、fontconfig 和 Node。")
    if not subprocess.check_output(["fc-list",":lang=zh"],timeout=10).strip():
        raise HTTPException(503,"请先安装中文字体。")
    filters = subprocess.check_output(["ffmpeg","-hide_banner","-filters"],timeout=10)
    encoders = subprocess.check_output(["ffmpeg","-hide_banner","-encoders"],timeout=10)
    if b" subtitles " not in filters or b" drawtext " not in filters or b" libx264 " not in encoders:
        raise HTTPException(503,"请安装含 libass、drawtext、libx264 的 FFmpeg。")
    data=bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>MAX:
            raise HTTPException(413,"照片超过 10 MiB。")
        data.extend(chunk)
    if not LOCK.acquire(False):
        raise HTTPException(409,"已有任务正在执行，请稍后恢复。")
    try:
        greeting=bytes.fromhex(request.headers.get("x-greeting","")).decode("utf8")
        await run_in_threadpool(configure,folder,bytes(data),aspect,motif,greeting)
        return status(folder)
    except (ValueError,OSError,subprocess.SubprocessError,Image.DecompressionBombError):
        raise HTTPException(422,"请检查 JPEG 或 PNG、祝福语、Node 和分镜配置。")
    finally:
        LOCK.release()


@app.post("/job/{job}/{action}")
def manage(job:str,action:str,consent:bool=False,review:bool=False):
    folder=directory(job)
    if not LOCK.acquire(False):
        raise HTTPException(409,"当前步骤运行中，请稍后恢复。")
    try:
        if not folder.is_dir():
            raise HTTPException(404,"本机未找到任务。")
        if action=="delete":
            shutil.rmtree(folder)
            return {"deleted":True}
        if action=="status":
            return status(folder)
        if action!="next" or not consent:
            raise HTTPException(403,"请确认授权和计费。")
        state=status(folder)
        return advance(folder, None if state["next"]=="MP4" else Vertex(), review)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502,"步骤暂停（"+type(exc).__name__+"）。检查凭据、配额、供应商任务或 FFmpeg，再恢复。")
    finally:
        LOCK.release()


@app.get("/file/{job}/{filename}")
def download(job:str,filename:str):
    folder=directory(job)
    if filename not in {"A.jpg","B.jpg","C.jpg","D.jpg","final.mp4","spring.srt"} or not (folder/filename).is_file():
        raise HTTPException(404)
    return FileResponse(folder/filename)


if __name__=="__main__":
    import uvicorn
    os.umask(0o077)
    uvicorn.run(app,host="127.0.0.1",port=8765,access_log=False)
