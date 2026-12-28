# 年年都在一起 · 单人本地制片台

用授权的单人成人照片制作 30 秒羊毛毡风格贺岁片。使用微信小程序的同一份 storyboard.js。此工具在个人电脑上单独运行，限受信任的本机用户。微信线上入口仍是制作指南。不要公开端口、反向代理、接入多租户环境或将它部署成公开 API。

## 启动

在仓库根目录执行以下命令。需要 Node 26、Python 3.11+、FFmpeg 7（含 ffprobe、libass、drawtext、libx264、AAC）、fontconfig 和 Noto Sans CJK SC 中文字体。Mac 和 Linux 使用独立 Python 环境。先配好允许访问 Vertex AI 的 Google Cloud Application Default Credentials 和计费项目，勿把密钥放入仓库或浏览器。

```bash
cd tools/spring-film
python3 -m venv .venv
source .venv/bin/activate
python -m pip install 'fastapi>=0.115,<1' 'uvicorn>=0.32,<1' 'httpx>=0.28,<1' 'Pillow>=11,<14' 'google-auth[requests]>=2.36,<3'
python -B -m unittest -v
export GOOGLE_CLOUD_PROJECT='your-project-id'
python studio.py
```

在同一台机器打开 http://127.0.0.1:8765 。本地测试使用内存中的合成图片和 FFmpeg 色块，替代模型请求，不需要项目或凭据。正式点击生成会调用外部付费 API，先在项目侧设置配额并检查模型可用性和费用。工作室没有金额上限功能，每个任务最多发起 11 次图片生成、7 次视频生成，另有轮询请求。新任务会重新计费。

## 制作与恢复

1. 选 JPEG / PNG（两边至少 512 像素，最多 10 MiB、2500 万像素），设定画幅、刺绣与不超过 20 字的片尾祝福。勾选授权，点击生成四张定妆图。照片由本机解码、纠正方向、重新编码，仅人物 A 请求附带真人照片。B 独立生成，C 参考 A/B，D 参考 C。A 成功后清理本机暂存源图。
2. 对照脸型、帽檐、三团额卷、身高比例及背部刺绣。不同意则暂停并清理。确认后按 2、5、7、1、3、4、6 顺序生成首帧，按 1 至 7 顺序提交图生视频。第七镜用 D、C，其余用 C、A、B。当前自动路径使用首帧，教程的可选尾帧仅供手动制作。
3. 保持标签页打开。每个视频保存供应商操作编号，间隔约 10 秒查询。刷新后在同一标签页重新确认授权并点恢复。若已进入出片阶段，再勾选角色确认并继续。浏览器一轮最多推进约 45 分钟。已完成文件可复用，发起请求后未收到操作编号或图片的步骤将锁定待核账。不要手动删除 intent 文件或盲目新建任务。关闭标签页会丢失恢复入口。
4. 合成器按 4、4、4、4、4、4、6 秒硬切，烧录字幕和 AI 标识，输出 720p、24 fps、720 帧、H.264 + 静音 AAC。下载 MP4 和 SRT，分享前检查动作接触、面部稳定性与字幕。若要配乐，在同一目录执行 `python render.py 素材目录 新片.mp4 --music 已授权音乐.wav --srt 字幕.srt --aspect 16:9`，素材为 01.mp4 至 07.mp4，竖屏换为 9:16。
5. 下载后删除本机任务。本机目录为 ~/.ailifetime/spring-film/任务编号，包含中间文件、模型操作编号和最终成片，请在私人磁盘上运行并清理遗留目录。删除不会取消已经提交的云端任务或替代供应商的保留政策。

## 接口与边界

默认图片模型 gemini-2.5-flash-image（global），视频模型 veo-3.1-generate-001（us-central1）。可用 SPRING_IMAGE_MODEL、SPRING_VIDEO_MODEL 指定同一 REST 契约的兼容模型，任务中途不接受切换。供应商审核拒绝、超时或缺段时停止。未对真实付费模型做验收，参考图无法保证跨镜完全一致。服务端本地文件锁与单进程限制只面向单用户，不提供生产鉴权、付费账本、自动续费或远端删除。

- [Google 图片生成](https://docs.cloud.google.com/gemini/platform/models/capabilities/image-generation)
- [Veo 图片转视频](https://docs.cloud.google.com/gemini/platform/models/video/generate-videos-from-an-image)
