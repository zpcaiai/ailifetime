---
name: spring-film-render
description: 将七段本机素材用 FFmpeg 合成为带中文字幕、AI 标识和 AAC 音轨的 30 秒 MP4，并核对帧数、时长和解码结果。
---

# 逐帧合成

依赖 Python 3.10+、FFmpeg 7、ffprobe、libx264、AAC、libass、drawtext、fontconfig、Noto Sans CJK SC。仅接受可信、已授权的本地素材，使用独立空输出位置。进入本技能目录执行：

```bash
python3 scripts/render.py ./clips ./final.mp4 --aspect 16:9
python3 scripts/render.py ./clips ./portrait.mp4 --aspect 9:16 --hd --music ./licensed.wav --srt ./references/spring.srt
```

- clips 下精确命名 01.mp4 至 07.mp4。前六段各至少 4 秒，结尾至少 6 秒。拒绝缺段、相同字节和越界字幕。画幅不匹配时等比例缩放填边。
- 先将输入标准化到 24 fps，各取 96 帧、末镜取 144 帧，按序硬切。保留独立 SRT，同时烧录字幕和 AI 标识。移除片段原音，未提供音乐时写入静音轨。配乐不足时补静音。
- 输出 H.264 yuv420p、AAC 48 kHz 双声道、720 帧，时长容差 42 毫秒。逐帧解码成功后才发布文件。输出 JSON 的 visualReview 为 NOT_RUN，需另行检查剪点、标识和视觉质量。
- 同目录输出需支持硬链接。若失败不覆盖原片，不进行远程发布。
