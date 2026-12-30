"""No external provider calls. Run with python -B -m unittest -v."""
import base64
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image

import studio


def picture():
    buf = io.BytesIO()
    Image.new("RGB", (768, 768), "orange").save(buf, "PNG")
    return buf.getvalue()


class Fixture:
    def __init__(self):
        self.images = []
        self.videos = []
        self.pending = set()

    def image(self, prompt, refs, aspect):
        self.images.append([p.stem for p in refs])
        return picture()

    def start(self, frame, prompt, seconds, aspect):
        self.videos.append((frame.stem, seconds, aspect))
        return str(len(self.videos))

    def poll(self, name):
        if name not in self.pending:
            self.pending.add(name)
            return None
        return subprocess.check_output([
            "ffmpeg", "-v", "error", "-f", "lavfi", "-i",
            f"color=c=0x{int(name)*27:02x}8040:s=320x180:d=7:r=25", "-c:v", "libx264",
            "-threads", "2", "-movflags", "frag_keyframe+empty_moov", "-f", "mp4", "pipe:1"
        ])


class StudioTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = Fixture()
        mocks = patch.multiple(studio, ROOT=Path(self.tmp.name), PROJECT="test",
                               Vertex=lambda: self.fixture)
        mocks.start()
        self.addCleanup(mocks.stop)
        self.client = TestClient(studio.app, base_url=studio.ORIGIN,
                                 headers={"Origin":studio.ORIGIN, "X-Film":"spring30"})
        self.addCleanup(self.client.close)
        self.job = "a"*32
        self.url = "/job/"+self.job
        self.start = self.url+"?aspect=16:9&motif=2&consent=true"
        self.next = self.url+"/next?consent=true&review=true"

    def test_pipeline(self):
        self.assertEqual(self.client.post(self.start,content=picture()).status_code,200)
        for _ in range(4):
            self.assertEqual(self.client.post(self.next).status_code,200)
        self.assertEqual(self.fixture.images,[["photo"],[],["A","B"],["C"]])
        self.assertFalse((studio.ROOT/self.job/"photo.jpg").exists())
        self.assertEqual(self.client.post(self.url+"/next?consent=true").status_code,409)
        self.assertEqual(self.client.get("/file/"+self.job+"/photo.jpg").status_code,404)
        self.assertEqual(self.client.get("/file/"+self.job+"/A.jpg").status_code,200)
        for _ in range(32):
            result=self.client.post(self.next)
            self.assertEqual(result.status_code,200,result.text[:200])
            if result.json()["done"]:
                break
        self.assertTrue(result.json()["done"])
        self.assertEqual(self.client.post(self.next).json()["done"],True)
        self.assertEqual(len(self.fixture.images),11)
        self.assertIn(["D","C"],self.fixture.images)
        self.assertEqual(self.fixture.videos,[(f"F{i+1}",t,"16:9") for i,t in enumerate([4]*6+[6])])
        self.assertEqual(self.client.get("/file/"+self.job+"/final.mp4").status_code,200)
        self.assertEqual(self.client.post(self.url+"/delete").status_code,200)
        self.assertFalse((studio.ROOT/self.job).exists())

    def test_limits(self):
        self.assertEqual(self.client.post(self.start,content=b"bad").status_code,422)
        self.assertEqual(self.client.post(self.start.replace("true","false"),content=picture()).status_code,400)
        self.assertEqual(self.client.post(self.start,headers={"Origin":"https://example.org"}).status_code,403)
        self.assertEqual(self.client.post(self.start,content=picture()).status_code,200)
        self.assertEqual(self.client.post(self.start.replace("motif=2","motif=1"),content=picture()).status_code,409)
        self.assertEqual(self.client.post(self.url+"/next").status_code,403)
        self.assertEqual(self.fixture.images,[])

    def test_post_timeout(self):
        self.client.post(self.start,content=picture())
        with patch.object(self.fixture,"image",side_effect=TimeoutError) as call:
            self.assertEqual(self.client.post(self.next).status_code,502)
            self.assertEqual(self.client.post(self.next).status_code,409)
            self.assertEqual(call.call_count,1)

    def test_provider_request_shapes(self):
        real = VertexClass.__new__(VertexClass)
        frame=Path(self.tmp.name)/"input.jpg"
        frame.write_bytes(studio.clean_image(picture()))
        payload=base64.b64encode(frame.read_bytes()).decode()
        with patch.object(real,"send",side_effect=[
            {"candidates":[{"content":{"parts":[{"inlineData":{"mimeType":"image/jpeg","data":payload}}]}}]},
            {"name":"op1"}, {"done":False},
            {"done":True,"response":{"videos":[{"bytesBase64Encoded":"aGVsbG8="}]}}
        ]) as send:
            self.assertEqual(real.image("A",[frame],"9:16"),frame.read_bytes())
            self.assertEqual(real.start(frame,"motion",6,"9:16"),"op1")
            self.assertEqual(send.call_args.args[1]["parameters"]["durationSeconds"],6)
            self.assertIsNone(real.poll("op1"))
            self.assertEqual(real.poll("op1"),b"hello")



    def test_jpeg_upload_and_animated_png_rejected(self):
        jpg = io.BytesIO()
        Image.new("RGB", (768, 640), "teal").save(jpg, "JPEG", quality=92)
        self.assertEqual(self.client.post(self.start, content=jpg.getvalue()).status_code, 200)
        self.assertEqual(self.client.post(self.url + "/delete").status_code, 200)
        apng = io.BytesIO()
        f1 = Image.new("RGB", (600, 600), "red")
        f2 = Image.new("RGB", (600, 600), "blue")
        f1.save(apng, "PNG", save_all=True, append_images=[f2])
        self.assertEqual(self.client.post(self.start, content=apng.getvalue()).status_code, 422)


VertexClass = studio.Vertex
