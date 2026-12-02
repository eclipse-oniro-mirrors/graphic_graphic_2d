# PixelMapFromSurface

## 适用范围

- `createPixelMapFromSurface` 系列 API 在 RS 侧的转换实现（输入是应用发来的 SurfaceBuffer）
- `GetPixelMapByProcessId` 把 RS 自己持有的 SurfaceBuffer 转成 PixelMap
- 指定区域截取（srcRect）
- 是否启用 Transform 变换（**仅 Vulkan 路径生效**，详见下文）

## 快速代码地图

| 文件 | 相对路径 | 职责 |
|------|----------|------|
| pixel_map_from_surface.h | `rosen/modules/create_pixelmap_surface/include/pixel_map_from_surface.h` | 对外自由函数声明 |
| rs_render_service_client.cpp | `render_service_base/src/platform/ohos/` | 把 buffer 发给 RS，不碰队列 |
| pixel_map_from_surface.cpp | `rosen/modules/create_pixelmap_surface/src/pixel_map_from_surface.cpp` | 实现 + 内部类 `PixelMapFromSurface` |
| pixelmapfromsurface_fuzzer | `rosen/modules/create_pixelmap_surface/test/fuzztest/pixelmapfromsurface_fuzzer/` | Vulkan 路径 fuzz（`RS_ENABLE_VK`） |
| pixelmapfromsurfacegl_fuzzer | `rosen/modules/create_pixelmap_surface/test/fuzztest/pixelmapfromsurfacegl_fuzzer/` | OpenGL 路径 fuzz（`RS_ENABLE_GL`，含 stub `RSSystemProperties` 把 `systemGpuApiType_` 硬编码为 `OPENGL`） |
| BUILD.gn | `rosen/modules/create_pixelmap_surface/` | 构建配置 |

## 核心模型

模块只对外暴露一个自由函数，内部委托给 `PixelMapFromSurface` 类：

```cpp
// 调用方持有 surfaceBuffer，并且已经等过它的 fence
std::shared_ptr<Media::PixelMap> CreatePixelMapFromSurfaceBuffer(
    sptr<SurfaceBuffer> surfaceBuffer,
    const Media::Rect& srcRect,
    bool transformEnabled = false,
    GraphicTransformType transform = GRAPHIC_ROTATE_NONE);
```

- 输入：SurfaceBuffer + 源矩形 + 是否应用变换 + 变换类型
- 输出：`Media::PixelMap` 共享指针（内部用 `unique_ptr`，返回时隐式转换）
- 模块不碰 BufferQueue：不 Acquire、不 Release、不等 fence。`Clear()` 只把 `surfaceBuffer_` 置空

以前还有一个 `CreatePixelMapFromSurface(sptr<Surface>, ...)`，在 RS 里对传进来的 producer 做
`AcquireLastFlushedBuffer`、`GetTransform`、`fence->Wait(3000)` 和 `ReleaseLastFlushedBuffer`。
队列在应用或 camera 等进程时，这些都变成 RS 同步回调对方，所以已经删掉，改由 image 框架在应用进程里完成，
见 `rs-render-resource.md` 的“从 Surface 创建 PixelMap”。

### GPU 后端分发

`PixelMapFromSurface::Create(sptr<SurfaceBuffer>, ...)` 按 `RSSystemProperties::GetGpuApiType()` 分派：

| GpuApiType | 路径 | 编译开关 |
| --- | --- | --- |
| `OPENGL` | `CreateForGL` → `GetPixelMapForGL` → `CreatePixelMapForGL` | `RS_ENABLE_GL` + `RS_ENABLE_UNI_RENDER` |
| `VULKAN` / `DDGR` | `CreateForVK` → `GetPixelMapForVK` | `RS_ENABLE_VK` |

未启用 GL/VK 时直接返回 nullptr。

### 像素拷贝是 GPU 绘制，不是 CPU memcpy

两条路径都用 GPU 把源 SurfaceBuffer 画进 PixelMap 的 DMA 内存，源码里**没有任何 CPU 读像素代码**：

- **GL 路径**（`CreatePixelMapForGL`、`DrawImage`）：
  1. `PixelMap::Create` 分配空 PixelMap
  2. `LocalDmaMemAlloc` 分配 DMA SurfaceBuffer，通过 `pixelmap->SetPixelsAddr(..., DMA_ALLOC, ...)` 注入 PixelMap
  3. 用同一块 DMA SurfaceBuffer 创建 EGLImageKHR + `GL_TEXTURE_2D` → 包成 `SkSurface`
  4. 把源 SurfaceBuffer 包成 EGLImage + `GL_TEXTURE_EXTERNAL_OES` → `SkImage`
  5. `canvas->drawImageRect(srcRect → dstRect)` GPU 绘制
  6. `flushAndSubmit(GrSyncCpu::kYes)` 同步落盘

- **VK 路径**（`GetPixelMapForVK`、`DrawImageRectVK`）：
  1. `LocalDmaMemAlloc` 给 PixelMap 注入 DMA 内存（若 `ShouldSwapDimensions()` 且 `transformEnabled_`，宽高对调）
  2. `Drawing::Surface::MakeFromBackendTexture` 创建目标 Surface
  3. `CreateDrawingImage` 把源 SurfaceBuffer 包成 `Drawing::Image`（`BuildFromTexture`）
  4. `CanvasDrawImage` 在画布上 `DrawImageRect`

### 像素格式

`DrawImage`（GL）/ `CanvasDrawImage`（VK）支持：

- `GRAPHIC_PIXEL_FMT_RGBA_8888`（默认）
- `GRAPHIC_PIXEL_FMT_BGRA_8888`
- `GRAPHIC_PIXEL_FMT_YCBCR_P010` / `YCRCB_P010` / `RGBA_1010102`：**仅 VK 路径**在 `CanvasDrawImage` 中走 `RSColorSpaceConvert`（VPE）做 HDR→SDR 色调映射（依赖 `USE_VIDEO_PROCESSING_ENGINE`）；GL 路径仅切 `colorType`/`glType`，不做色域转换

### Transform 处理（仅 VK 路径）

- `transformEnabled` 默认 false，**完全不应用变换**
- 变换类型由调用方传入。`createPixelMapFromSurface` 链路里是应用侧 Acquire 后调 `IBufferProducer::GetTransform()`
  读到的队列当前 transform，和改造前 RS 的取法一致。不用 `SurfaceBuffer::GetSurfaceBufferTransform()`：跨进程时
  buffer 带过来的是申请配置里的 transform，不是 flush 时设的
- VK 路径在 `CanvasDrawImage → CreateMatrixBySurface` 中按 `transform_` 类型应用矩阵，覆盖 10 种：`ROTATE_90/180/270`、`FLIP_H/V`、`FLIP_H_ROT90/180/270`、`FLIP_V_ROT90/180/270`
- 维度交换（90/270 系列）由 `ShouldSwapDimensions()` 决定，会同时影响 PixelMap 的分配尺寸
- **GL 路径目前完全忽略 `transformEnabled_` 与 `transform_`**，`DrawImage` 直接用原始 srcRect 绘制——是遗漏还是有意为之需要确认

### 边界与异常

- `surfaceBuffer == nullptr`：返回 nullptr
- srcRect 非法或越界 buffer 宽高：`IsSrcRectValid` 完整校验（含 int64 防溢出），返回 nullptr
- 受保护 buffer、transform 越界：本模块不查。stub 读 parcel 时查 transform，render_server 转发前查受保护，
  `RSRenderPipelineAgent::CreatePixelMapFromSurfaceBuffer` 两项再各查一次
- GPU context 不可用（`RSBackgroundThread::Instance().GetShareGPUContext() == nullptr`）：返回 nullptr

## 设计背景与决策理由

| 决策 | 代码体现 | 设计意图 |
|------|----------|----------|
| 只收 SurfaceBuffer | `CreatePixelMapFromSurfaceBuffer` | buffer 归调用方管，RS 不回调队列所在进程 |
| transformEnabled 默认 false | `bool transformEnabled = false` | 默认不应用变换，截图通常需要屏幕原始方向 |
| 返回 shared_ptr | `std::shared_ptr<Media::PixelMap>` | 自动管理 PixelMap 生命周期；内部 `unique_ptr` 在自由函数返回时隐式转换 |
| 两套 fuzz 测试 | surface（VK）/ surfacegl（GL） | 覆盖两种 GPU 后端路径，**不是** "CPU buffer vs GPU buffer" |
| PixelMap 用 DMA 内存 | `LocalDmaMemAlloc` + `SetPixelsAddr(DMA_ALLOC)` | 与 GPU 绘制路径零拷贝对接 |
| 应用侧用 `AcquireLastFlushedBuffer` | image 仓 `CreatePixelMapFromLastFlushedBuffer` | 拷贝期间 producer 不能复用这块 buffer |
| 应用侧等 fence，超时直接失败 | 同上 | 不读没画完的帧，也不占 RSBackgroundThread |
| GL 路径 `GrSyncCpu::kYes` | `directContext->flushAndSubmit(GrSyncCpu::kYes)` | 强制 CPU 同步，确保返回 PixelMap 时像素已落盘 |
