/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <cstring>
#include <memory>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-tag.h"
#include "image_type.h"
#include "parameters.h"
#include "pixel_map.h"
#include "pixel_map_parcel.h"
#include "rs_profiler.h"
#include "rs_profiler_cache.h"
#include "rs_profiler_pixelmap.h"
#include "surface_buffer.h"
#include "platform/common/rs_system_properties.h"

using OHOS::sptr;
using OHOS::SurfaceBuffer;
using OHOS::Media::AllocatorType;
using OHOS::Media::ImageInfo;
using OHOS::Media::PIXEL_MAP_ERR;
using OHOS::Media::PixelMap;
using OHOS::Media::PixelMemInfo;
using OHOS::Rosen::RSProfiler;

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr int TEN = 10;
constexpr int HUNDRED = 100;

HWTEST(RSProfilerPixelMapTest, MarshalPixelMap, TestSize.Level1)
{
    OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    auto successfulMarshaling = RSProfiler::MarshalPixelMap(parcel, map);
    EXPECT_TRUE(successfulMarshaling);
}

HWTEST(RSProfilerPixelMapTest, UnmarshalPixelMap, TestSize.Level1)
{
    OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    RSProfiler::testing_ = true;

    Parcel parcel;
    auto pixelMap = RSProfiler::UnmarshalPixelMap(parcel, nullptr);

    EXPECT_EQ(pixelMap, nullptr);
}

#ifdef USE_VIDEO_PROCESSING_ENGINE
HWTEST(RSProfilerPixelMapTest, PlaybackParcel, TestSize.Level1)
{
    OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    RSProfiler::testing_ = true;
    RSProfiler::SetThreadSubMode(SubMode::READ_EMUL);

    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);

    uint8_t parcelMemory[sizeof(Parcel) + 1];
    auto* parcelPtr = new (parcelMemory + 1) Parcel;

    auto successfulMarshaling = RSProfiler::MarshalPixelMap(*parcelPtr, map);
    EXPECT_TRUE(successfulMarshaling);

    auto pixelMap = RSProfiler::UnmarshalPixelMap(*parcelPtr, nullptr);

    EXPECT_NE(pixelMap, nullptr);
    parcelPtr->~Parcel();
}
#endif

HWTEST(RSProfilerPixelMapTest, MarshalUnmarshalNstdPixelMap, TestSize.Level1)
{
    OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    constexpr auto PIXELMAP_STRING_PIXEL_CHECK = "persist.graphic.profiler.pixelcheck";
    OHOS::system::SetParameter(PIXELMAP_STRING_PIXEL_CHECK, "1");
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }
 
    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto successfulMarshaling = RSProfiler::MarshalPixelMap(parcel, map);
    EXPECT_TRUE(successfulMarshaling);
 
    // This will use UnmarshalPixelMapNstd
    auto pixelMapNstd = RSProfiler::UnmarshalPixelMap(parcel, nullptr);
 
    EXPECT_NE(pixelMapNstd, nullptr);
    OHOS::system::SetParameter(PIXELMAP_STRING_PIXEL_CHECK, "0");
}

HWTEST(RSProfilerPixelMapTest, MarshalUnmarshalPixelMap, TestSize.Level1)
{
    OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto successfulMarshaling = RSProfiler::MarshalPixelMap(parcel, map);
    EXPECT_TRUE(successfulMarshaling);

    auto pixelMap = RSProfiler::UnmarshalPixelMap(parcel, nullptr);

    EXPECT_NE(pixelMap, nullptr);
}

namespace {
// Flag bits written by RSProfiler::MarshalPixelMap, keep in sync with rs_profiler_pixelmap.cpp.
constexpr uint8_t PIXELMAP_FLAG_PROFILER = 1 << 0;
constexpr uint8_t PIXELMAP_FLAG_PIXEL_CHECK = 1 << 1;
constexpr const char* PROFILER_ENABLED_PARAM = "persist.graphic.profiler.enabled";
// The profiler switches are read through cached system parameters that are updated asynchronously.
constexpr int32_t MAX_SWITCH_WAIT_TIMES = 200;
constexpr int32_t SWITCH_WAIT_TIME_US = 10000; // 10 ms

// Restores the pixel check switch when the test leaves, even if an assertion fails.
class PixelCheckSwitchGuard {
public:
    explicit PixelCheckSwitchGuard(bool enabled)
    {
        OHOS::system::SetParameter(PROFILER_ENABLED_PARAM, "1");
        RSSystemProperties::SetProfilerPixelCheckMode(enabled);
    }
    ~PixelCheckSwitchGuard()
    {
        RSSystemProperties::SetProfilerPixelCheckMode(false);
    }
    PixelCheckSwitchGuard(const PixelCheckSwitchGuard&) = delete;
    PixelCheckSwitchGuard& operator=(const PixelCheckSwitchGuard&) = delete;
};

bool WaitForProfilerSwitches(bool pixelCheckEnabled)
{
    for (int32_t i = 0; i < MAX_SWITCH_WAIT_TIMES; ++i) {
        if (RSSystemProperties::GetProfilerEnabled() &&
            RSSystemProperties::GetProfilerPixelCheckMode() == pixelCheckEnabled) {
            return true;
        }
        usleep(SWITCH_WAIT_TIME_US);
    }
    return false;
}

// Creates a heap pixel map whose bytes do not depend on the pixel format, so that the bytes of a
// replayed pixel map can be compared with the recorded ones.
std::shared_ptr<PixelMap> CreatePixelMapWithPattern(Media::PixelFormat format)
{
    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = format;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    options.editable = true;
    auto pixelMap = PixelMap::Create(options);
    auto* pixels = pixelMap ? static_cast<uint8_t*>(pixelMap->GetWritablePixels()) : nullptr;
    if (pixels == nullptr) {
        return nullptr;
    }
    const int32_t rowBytes = TEN * pixelMap->GetPixelBytes();
    for (int32_t row = 0; row < TEN; ++row) {
        for (int32_t i = 0; i < rowBytes; ++i) {
            pixels[row * pixelMap->GetRowStride() + i] = static_cast<uint8_t>(row * rowBytes + i);
        }
    }
    return pixelMap;
}

// Reads the flag byte at the start of the parcel without consuming it.
bool ReadMarshalFlags(Parcel& parcel, uint8_t& flags)
{
    const size_t readPosition = parcel.GetReadPosition();
    if (!parcel.RewindRead(0) || !parcel.ReadUint8(flags)) {
        return false;
    }
    return parcel.RewindRead(readPosition);
}

// Compares the pixel rows of two pixel maps. The padding at the end of a row is not compared.
bool IsSamePixels(PixelMap* recorded, PixelMap* replayed)
{
    if (recorded == nullptr || replayed == nullptr || recorded->GetPixelFormat() != replayed->GetPixelFormat() ||
        recorded->GetWidth() != replayed->GetWidth() || recorded->GetHeight() != replayed->GetHeight()) {
        return false;
    }
    const int32_t rowBytes = recorded->GetWidth() * recorded->GetPixelBytes();
    for (int32_t row = 0; row < recorded->GetHeight(); ++row) {
        if (std::memcmp(recorded->GetPixels() + row * recorded->GetRowStride(),
                replayed->GetPixels() + row * replayed->GetRowStride(), static_cast<size_t>(rowBytes)) != 0) {
            return false;
        }
    }
    return true;
}
} // namespace

/*
 * @tc.name: MarshalUnmarshalF16PixelMapWithPixelCheck
 * @tc.desc: In pixel check mode an RGBA_F16 pixel map is recorded with the regular pixel map layout
 *           instead of the record layout, and the replay side rebuilds it with the same pixels.
 * @tc.type: FUNC
 */
HWTEST(RSProfilerPixelMapTest, MarshalUnmarshalF16PixelMapWithPixelCheck, TestSize.Level1)
{
    PixelCheckSwitchGuard switchGuard(true);
    ASSERT_TRUE(WaitForProfilerSwitches(true));
    RSProfiler::testing_ = true;
    auto pixelMap = CreatePixelMapWithPattern(Media::PixelFormat::RGBA_F16);
    ASSERT_NE(pixelMap, nullptr);

    Parcel parcel;
    ASSERT_TRUE(RSProfiler::MarshalPixelMap(parcel, pixelMap));

    uint8_t flags = 0;
    ASSERT_TRUE(ReadMarshalFlags(parcel, flags));
    EXPECT_NE(flags & PIXELMAP_FLAG_PROFILER, 0);
    EXPECT_EQ(flags & PIXELMAP_FLAG_PIXEL_CHECK, 0);

    std::unique_ptr<PixelMap> replayed(RSProfiler::UnmarshalPixelMap(parcel, nullptr));
    ASSERT_NE(replayed, nullptr);
    EXPECT_EQ(replayed->GetPixelFormat(), Media::PixelFormat::RGBA_F16);
    EXPECT_TRUE(IsSamePixels(pixelMap.get(), replayed.get()));
}

/*
 * @tc.name: MarshalPixelMapWithPixelCheckKeepsRecordLayout
 * @tc.desc: In pixel check mode a pixel map that the record layout supports is still recorded with
 *           that layout.
 * @tc.type: FUNC
 */
HWTEST(RSProfilerPixelMapTest, MarshalPixelMapWithPixelCheckKeepsRecordLayout, TestSize.Level1)
{
    PixelCheckSwitchGuard switchGuard(true);
    ASSERT_TRUE(WaitForProfilerSwitches(true));
    RSProfiler::testing_ = true;
    auto pixelMap = CreatePixelMapWithPattern(Media::PixelFormat::RGBA_8888);
    ASSERT_NE(pixelMap, nullptr);

    Parcel parcel;
    ASSERT_TRUE(RSProfiler::MarshalPixelMap(parcel, pixelMap));

    uint8_t flags = 0;
    ASSERT_TRUE(ReadMarshalFlags(parcel, flags));
    EXPECT_NE(flags & PIXELMAP_FLAG_PROFILER, 0);
    EXPECT_NE(flags & PIXELMAP_FLAG_PIXEL_CHECK, 0);

    std::unique_ptr<PixelMap> replayed(RSProfiler::UnmarshalPixelMap(parcel, nullptr));
    ASSERT_NE(replayed, nullptr);
    EXPECT_EQ(replayed->GetPixelFormat(), Media::PixelFormat::RGBA_8888);
    EXPECT_TRUE(IsSamePixels(pixelMap.get(), replayed.get()));
}

/*
 * @tc.name: MarshalUnmarshalF16PixelMapWithoutPixelCheck
 * @tc.desc: With pixel check mode switched off an RGBA_F16 pixel map is recorded and replayed
 *           through the regular pixel map layout.
 * @tc.type: FUNC
 */
HWTEST(RSProfilerPixelMapTest, MarshalUnmarshalF16PixelMapWithoutPixelCheck, TestSize.Level1)
{
    PixelCheckSwitchGuard switchGuard(false);
    ASSERT_TRUE(WaitForProfilerSwitches(false));
    RSProfiler::testing_ = true;
    auto pixelMap = CreatePixelMapWithPattern(Media::PixelFormat::RGBA_F16);
    ASSERT_NE(pixelMap, nullptr);

    Parcel parcel;
    ASSERT_TRUE(RSProfiler::MarshalPixelMap(parcel, pixelMap));

    uint8_t flags = 0;
    ASSERT_TRUE(ReadMarshalFlags(parcel, flags));
    EXPECT_NE(flags & PIXELMAP_FLAG_PROFILER, 0);
    EXPECT_EQ(flags & PIXELMAP_FLAG_PIXEL_CHECK, 0);

    std::unique_ptr<PixelMap> replayed(RSProfiler::UnmarshalPixelMap(parcel, nullptr));
    ASSERT_NE(replayed, nullptr);
    EXPECT_EQ(replayed->GetPixelFormat(), Media::PixelFormat::RGBA_F16);
    EXPECT_TRUE(IsSamePixels(pixelMap.get(), replayed.get()));
}

/*
 * @tc.name: RecordParcelLayoutCannotReadF16PixelMap
 * @tc.desc: PixelMapRecordParcel writes an RGBA_F16 pixel map but cannot read it back. This is the
 *           reason why RSProfiler::MarshalPixelMap does not use the record layout for RGBA_F16.
 * @tc.type: FUNC
 */
HWTEST(RSProfilerPixelMapTest, RecordParcelLayoutCannotReadF16PixelMap, TestSize.Level1)
{
    RSProfiler::testing_ = true;
    auto pixelMap = CreatePixelMapWithPattern(Media::PixelFormat::RGBA_F16);
    ASSERT_NE(pixelMap, nullptr);

    Parcel parcel;
    ASSERT_TRUE(Media::PixelMapRecordParcel::MarshallingPixelMapForRecord(parcel, *pixelMap));

    ImageInfo imageInfo;
    PixelMemInfo pixelMemInfo;
    PIXEL_MAP_ERR error {};
    auto* replayed = Media::PixelMapRecordParcel::StartUnmarshalling(parcel, imageInfo, pixelMemInfo, error);
    EXPECT_EQ(replayed, nullptr);
    delete replayed;
}

class RSProfilerPixelMapStorageTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        OHOS::system::SetParameter("persist.graphic.profiler.enabled", "1");
    }
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override
    {
        ImageCache::Reset();
    }
};

HWTEST_F(RSProfilerPixelMapStorageTest, PushPullHeapPixelMap, TestSize.Level1)
{
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto id = ImageCache::New();
    auto successfulPushMap = PixelMapStorage::Push(id, *map);

    EXPECT_TRUE(successfulPushMap);

    auto memory = std::make_shared<std::array<uint8_t, HUNDRED>>();

    ImageInfo imageInfo;
    PixelMemInfo pixelMemInfo = { .base = memory->data(),
        .context = nullptr,
        .bufferSize = sizeof(*memory),
        .allocatorType = AllocatorType::HEAP_ALLOC,
        .isAstc = false,
        .displayOnly = false };
    size_t skipBytes;
    auto successfulPull = PixelMapStorage::Pull(id, imageInfo, pixelMemInfo, skipBytes);

    EXPECT_TRUE(successfulPull);

    auto id2 = ImageCache::New();
    auto successfulPushMemory = PixelMapStorage::Push(id2, imageInfo, pixelMemInfo, skipBytes);

    EXPECT_TRUE(successfulPushMemory);

    ImageInfo defaultImageInfo;
    PixelMemInfo defaultPixelMemInfo;
    size_t defaultSkipBytes;
    auto successfulDefaultPull = PixelMapStorage::Pull(id2, defaultImageInfo, defaultPixelMemInfo, defaultSkipBytes);

    EXPECT_TRUE(successfulDefaultPull);
}

HWTEST_F(RSProfilerPixelMapStorageTest, PushPullSharedPixelMap, TestSize.Level1)
{
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto id = ImageCache::New();
    auto successfulPushMap = PixelMapStorage::Push(id, *map);

    EXPECT_TRUE(successfulPushMap);

    ImageInfo imageInfo;

    PixelMemInfo pixelMemInfo = { .base = reinterpret_cast<uint8_t*>(malloc(HUNDRED)),
        .context = nullptr,
        .bufferSize = HUNDRED,
        .allocatorType = AllocatorType::SHARE_MEM_ALLOC,
        .isAstc = false,
        .displayOnly = false };
    size_t skipBytes;
    auto successfulPull = PixelMapStorage::Pull(id, imageInfo, pixelMemInfo, skipBytes);

    EXPECT_TRUE(successfulPull);
    EXPECT_NE(pixelMemInfo.base, nullptr);
    EXPECT_EQ(pixelMemInfo.bufferSize, HUNDRED);

    auto id2 = ImageCache::New();
    auto successfulPushMemory = PixelMapStorage::Push(id2, imageInfo, pixelMemInfo, skipBytes);

    EXPECT_TRUE(successfulPushMemory);

    ImageInfo defaultImageInfo;
    PixelMemInfo defaultPixelMemInfo;
    size_t defaultSkipBytes;
    auto successfulDefaultPull = PixelMapStorage::Pull(id2, defaultImageInfo, defaultPixelMemInfo, defaultSkipBytes);

    EXPECT_TRUE(successfulDefaultPull);
}

HWTEST_F(RSProfilerPixelMapStorageTest, PushPullDMAPixelMap, TestSize.Level1)
{
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::DMA_ALLOC;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto id = ImageCache::New();
    auto successfulPushMap = PixelMapStorage::Push(id, *map);
    std::cout << "Pushed map" << std::endl;

    EXPECT_TRUE(successfulPushMap);

    ImageInfo imageInfo;
    PixelMemInfo pixelMemInfo = { .base = reinterpret_cast<uint8_t*>(malloc(HUNDRED)),
        .context = nullptr,
        .bufferSize = HUNDRED,
        .allocatorType = AllocatorType::DMA_ALLOC,
        .isAstc = false,
        .displayOnly = false };
    size_t skipBytes;
    auto successfulPull = PixelMapStorage::Pull(id, imageInfo, pixelMemInfo, skipBytes);
    std::cout << "Pulled map" << std::endl;

    EXPECT_TRUE(successfulPull);

    auto id2 = ImageCache::New();
    auto successfulPushMemory = PixelMapStorage::Push(id2, imageInfo, pixelMemInfo, skipBytes);
    std::cout << "Pushed memory" << std::endl;

    EXPECT_TRUE(successfulPushMemory);

    ImageInfo defaultImageInfo;
    PixelMemInfo defaultPixelMemInfo;
    size_t defaultSkipBytes;
    auto successfulDefaultPull = PixelMapStorage::Pull(id2, defaultImageInfo, defaultPixelMemInfo, defaultSkipBytes);
    std::cout << "Pulled memory" << std::endl;

    EXPECT_TRUE(successfulDefaultPull);
}

HWTEST_F(RSProfilerPixelMapStorageTest, AlmostFullStorage, TestSize.Level1)
{
    // Constant defined in PixelMapStorage::Fits
    constexpr auto maxConsumption = 1024u * 1024u * 1024u;
    ImageCache::consumption_ = maxConsumption - 50;
    RSProfiler::testing_ = true;
    std::vector<uint32_t> colors(HUNDRED);
    for (int i = 0; i < colors.size(); ++i) {
        colors[i] = 4 * i;
    }

    Media::InitializationOptions options;
    options.size.width = TEN;
    options.size.height = TEN;
    options.srcRowStride = 0;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.allocatorType = AllocatorType::HEAP_ALLOC;
    Parcel parcel;
    std::shared_ptr<Media::PixelMap> map = Media::PixelMap::Create(colors.data(), colors.size(), options);
    EXPECT_NE(map, nullptr);
    auto id = ImageCache::New();
    auto unsuccessfulPushMap = PixelMapStorage::Push(id, *map);

    EXPECT_FALSE(unsuccessfulPushMap);

    auto memory = std::make_shared<std::array<uint8_t, HUNDRED>>();

    ImageInfo imageInfo;
    PixelMemInfo pixelMemInfo = { .base = memory->data(),
        .context = nullptr,
        .bufferSize = sizeof(*memory),
        .allocatorType = AllocatorType::HEAP_ALLOC,
        .isAstc = false,
        .displayOnly = false };
    size_t skipBytes = 0;
    auto successfulDefaultPullWithFullStorage = PixelMapStorage::Pull(id, imageInfo, pixelMemInfo, skipBytes);

    EXPECT_TRUE(successfulDefaultPullWithFullStorage);

    auto memory_v2 = std::make_shared<std::array<uint8_t, HUNDRED>>();

    PixelMemInfo pixelMemInfo_v2 = { .base = memory_v2->data(),
        .context = nullptr,
        .bufferSize = HUNDRED,
        .allocatorType = AllocatorType::HEAP_ALLOC,
        .isAstc = false,
        .displayOnly = false };

    auto id2 = ImageCache::New();
    auto unsuccessfulPushMemory = PixelMapStorage::Push(id2, imageInfo, pixelMemInfo_v2, skipBytes);

    EXPECT_FALSE(unsuccessfulPushMemory);

    ImageInfo defaultImageInfo;
    PixelMemInfo defaultPixelMemInfo;
    size_t defaultSkipBytes;
    auto successfulDefaultPull = PixelMapStorage::Pull(id2, defaultImageInfo, defaultPixelMemInfo, defaultSkipBytes);

    EXPECT_TRUE(successfulDefaultPull);
}

HWTEST_F(RSProfilerPixelMapStorageTest, CopyImageData, TestSize.Level1)
{
    std::vector<uint8_t> dstImage;
    dstImage.reserve(HUNDRED);
    Image image;
    image.data.resize(HUNDRED);
    bool successfulCopied = PixelMapStorage::CopyImageData(image, dstImage.data(), dstImage.capacity());
    EXPECT_TRUE(successfulCopied);
}

HWTEST_F(RSProfilerPixelMapStorageTest, CopyImageDataJpeg, TestSize.Level1)
{
    const int CHANNELS = 3;
    Image jpegImg;
    jpegImg.data.resize(sizeof(TextureHeader) + CHANNELS * HUNDRED);

    TextureHeader* header = reinterpret_cast<TextureHeader*>(jpegImg.data.data());

    header->rgbEncodedSize = HUNDRED;
    header->totalOriginalSize = CHANNELS * HUNDRED;
    header->magicNumber = 'JPEG';

    std::vector<uint8_t> dstImage;
    dstImage.reserve(HUNDRED * TEN);

    bool copiedJpeg = PixelMapStorage::CopyImageData(jpegImg, dstImage.data(), dstImage.capacity());
    EXPECT_TRUE(copiedJpeg);
}

HWTEST_F(RSProfilerPixelMapStorageTest, CopyImageDataLZ4, TestSize.Level1)
{
    const int CHANNELS = 3;
    Image xlzz4Img;
    xlzz4Img.data.resize(sizeof(TextureHeader) + CHANNELS * HUNDRED);

    TextureHeader* header = reinterpret_cast<TextureHeader*>(xlzz4Img.data.data());

    header->totalOriginalSize = CHANNELS * HUNDRED;
    header->magicNumber = 'XLZ4';

    std::vector<uint8_t> dstImage;
    dstImage.reserve(HUNDRED * TEN);

    bool copiedLz4 = PixelMapStorage::CopyImageData(xlzz4Img, dstImage.data(), dstImage.capacity());
    EXPECT_TRUE(copiedLz4);
}

HWTEST_F(RSProfilerPixelMapStorageTest, CopyImageDataFailing, TestSize.Level1)
{
    std::vector<uint8_t> dstImage;
    dstImage.reserve(HUNDRED);
    Image image;
    image.data.resize(HUNDRED);
    {
        std::cout << "Copy from null source" << std::endl;
        bool nullSrc = PixelMapStorage::CopyImageData(nullptr, std::numeric_limits<size_t>::max(),
            dstImage.data(), dstImage.capacity());
        EXPECT_FALSE(nullSrc);
    }
    {
        std::cout << "Copy to null destination" << std::endl;
        bool nullDst = PixelMapStorage::CopyImageData(image, nullptr, 100);
        EXPECT_FALSE(nullDst);
    }
    {
        std::cout << "Copy from empty source" << std::endl;
        std::vector<uint8_t> emptySrcImage;
        bool emptySrc = PixelMapStorage::CopyImageData(
            emptySrcImage.data(), emptySrcImage.size(), dstImage.data(), dstImage.capacity());
        EXPECT_FALSE(emptySrc);
    }
    {
        std::cout << "Copy to empty destination" << std::endl;
        std::vector<uint8_t> emptyDstImage;
        bool emptyDst = PixelMapStorage::CopyImageData(image, emptyDstImage.data(), 0);
        EXPECT_FALSE(emptyDst);
    }
}

} // namespace OHOS::Rosen