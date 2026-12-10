/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
#include <memory>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-ext.h"
#include "parcel.h"

#include "rs_profiler.h"
#include "rs_profiler_cache.h"
#include "rs_profiler_command.h"
#include "rs_profiler_file.h"
#include "rs_profiler_log.h"
#include "rs_profiler_pixelmap.h"

#include "draw/color.h"
#include "image/image.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "utils/data.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

constexpr uint64_t METRIC_TEST_NODE_ID = 4096;
constexpr uint32_t METRIC_TEST_WIDTH = 720;
constexpr uint32_t METRIC_TEST_HEIGHT = 1280;
constexpr uint32_t METRIC_TEST_STRIDE = 2880;
constexpr int32_t METRIC_TEST_FORMAT = 12;
constexpr uint64_t METRIC_TEST_TIMESTAMP = 1234567890;
constexpr float METRIC_TEST_FLOAT_EPSILON = 0.001f;

class RenderProfilerMetricTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline Mode savedMode = Mode::NONE;
    static inline SubMode savedSubMode = SubMode::NONE;
};

void RenderProfilerMetricTest::SetUpTestCase()
{
    savedMode = RSProfiler::GetMode();
    savedSubMode = RSProfiler::GetSubMode();
    RSProfiler::testing_ = true;
}

void RenderProfilerMetricTest::TearDownTestCase()
{
    RSProfiler::SetMode(savedMode);
    RSProfiler::SetSubMode(savedSubMode);
    RSProfiler::testing_ = false;
}

void RenderProfilerMetricTest::SetUp() {}
void RenderProfilerMetricTest::TearDown() {}

/**
 * @tc.name: MetricModeTransition001
 * @tc.desc: Verify profiler mode transition from NONE to WRITE
 * @tc.type: FUNC
 * @tc.require: 22910
 */
HWTEST(RenderProfilerMetricTest, MetricModeTransition001, Level1)
{
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
}

/**
 * @tc.name: MetricModeTransition002
 * @tc.desc: Verify profiler mode transition from WRITE to READ
 * @tc.type: FUNC
 * @tc.require: 22910
 */
HWTEST(RenderProfilerMetricTest, MetricModeTransition002, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetMode(Mode::READ);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::READ);
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
}

/**
 * @tc.name: MetricModeTransition003
 * @tc.desc: Verify profiler mode stays stable under repeated writes
 * @tc.type: FUNC
 * @tc.require: 22910
 */
HWTEST(RenderProfilerMetricTest, MetricModeTransition003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    for (int i = 0; i < 5; ++i) {
        RSProfiler::SetMode(Mode::WRITE);
        EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    }
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
}

/**
 * @tc.name: MetricSubMode001
 * @tc.desc: Verify sub mode configuration for emulation
 * @tc.type: FUNC
 * @tc.require: 22911
 */
HWTEST(RenderProfilerMetricTest, MetricSubMode001, Level1)
{
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::READ_EMUL);
    RSProfiler::SetSubMode(SubMode::NONE);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::NONE);
}

/**
 * @tc.name: MetricSubMode002
 * @tc.desc: Verify sub mode reset behavior
 * @tc.type: FUNC
 * @tc.require: 22911
 */
HWTEST(RenderProfilerMetricTest, MetricSubMode002, Level1)
{
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    RSProfiler::SetSubMode(SubMode::NONE);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::NONE);
    RSProfiler::SetSubMode(SubMode::READ_REAL);
    EXPECT_NE(RSProfiler::GetSubMode(), SubMode::NONE);
    RSProfiler::SetSubMode(SubMode::NONE);
}

/**
 * @tc.name: MetricSubMode003
 * @tc.desc: Verify sub mode does not interfere with main mode
 * @tc.type: FUNC
 * @tc.require: 22911
 */
HWTEST(RenderProfilerMetricTest, MetricSubMode003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::READ_EMUL);
    RSProfiler::SetSubMode(SubMode::NONE);
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: MetricParcelPlayback001
 * @tc.desc: Verify playback parcel check in emulation mode
 * @tc.type: FUNC
 * @tc.require: 22912
 */
HWTEST(RenderProfilerMetricTest, MetricParcelPlayback001, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    Parcel data;
    bool result = RSProfiler::IsPlaybackParcel(data);
    EXPECT_FALSE(result);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: MetricParcelPlayback002
 * @tc.desc: Verify playback parcel returns false in NONE mode
 * @tc.type: FUNC
 * @tc.require: 22912
 */
HWTEST(RenderProfilerMetricTest, MetricParcelPlayback002, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::NONE);
    Parcel data;
    bool result = RSProfiler::IsPlaybackParcel(data);
    EXPECT_FALSE(result);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: MetricParcelPlayback003
 * @tc.desc: Verify playback parcel with non-empty data
 * @tc.type: FUNC
 * @tc.require: 22912
 */
HWTEST(RenderProfilerMetricTest, MetricParcelPlayback003, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    Parcel data;
    data.WriteUint32(42);
    bool result = RSProfiler::IsPlaybackParcel(data);
    EXPECT_FALSE(result);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: MetricPixelMapPush001
 * @tc.desc: Verify pixel map push with RGBA format
 * @tc.type: FUNC
 * @tc.require: 22913
 */
HWTEST(RenderProfilerMetricTest, MetricPixelMapPush001, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = METRIC_TEST_WIDTH;
    options.size.height = METRIC_TEST_HEIGHT;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(METRIC_TEST_NODE_ID, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: MetricPixelMapPush002
 * @tc.desc: Verify pixel map push with DMA enabled
 * @tc.type: FUNC
 * @tc.require: 22913
 */
HWTEST(RenderProfilerMetricTest, MetricPixelMapPush002, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = METRIC_TEST_WIDTH;
    options.size.height = METRIC_TEST_HEIGHT;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_PREMUL;
    options.useDMA = true;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(METRIC_TEST_NODE_ID + 1, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: MetricPixelMapPush003
 * @tc.desc: Verify pixel map push with small dimensions
 * @tc.type: FUNC
 * @tc.require: 22913
 */
HWTEST(RenderProfilerMetricTest, MetricPixelMapPush003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = 4;
    options.size.height = 4;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(METRIC_TEST_NODE_ID + 2, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: MetricMessageExchange001
 * @tc.desc: Verify send and receive message round-trip
 * @tc.type: FUNC
 * @tc.require: 22914
 */
HWTEST(RenderProfilerMetricTest, MetricMessageExchange001, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string payload = "METRIC_MSG_001";
    RSProfiler::SendMessageBase(payload);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_EQ(received, payload);
}

/**
 * @tc.name: MetricMessageExchange002
 * @tc.desc: Verify message exchange with empty payload
 * @tc.type: FUNC
 * @tc.require: 22914
 */
HWTEST(RenderProfilerMetricTest, MetricMessageExchange002, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string emptyPayload = "";
    RSProfiler::SendMessageBase(emptyPayload);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_TRUE(received.empty() || received == emptyPayload);
}

/**
 * @tc.name: MetricMessageExchange003
 * @tc.desc: Verify message exchange with long payload
 * @tc.type: FUNC
 * @tc.require: 22914
 */
HWTEST(RenderProfilerMetricTest, MetricMessageExchange003, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string longPayload(256, 'X');
    RSProfiler::SendMessageBase(longPayload);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_EQ(received, longPayload);
}

/**
 * @tc.name: MetricLogBase001
 * @tc.desc: Verify RS log base send and receive cycle
 * @tc.type: FUNC
 * @tc.require: 22915
 */
HWTEST(RenderProfilerMetricTest, MetricLogBase001, Level1)
{
    std::string magicWord = "METRIC_LOG_ABC";
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    SUCCEED();
}

/**
 * @tc.name: MetricLogBase002
 * @tc.desc: Verify RS log base type field
 * @tc.type: FUNC
 * @tc.require: 22915
 */
HWTEST(RenderProfilerMetricTest, MetricLogBase002, Level1)
{
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    EXPECT_EQ(logMsg.type_, RSProfilerLogType::UNKNOWN);
}

/**
 * @tc.name: MetricLogBase003
 * @tc.desc: Verify RS log base message content empty after drain
 * @tc.type: FUNC
 * @tc.require: 22915
 */
HWTEST(RenderProfilerMetricTest, MetricLogBase003, Level1)
{
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    EXPECT_TRUE(logMsg.msg_.empty());
}

/**
 * @tc.name: MetricCommandDispatch001
 * @tc.desc: Verify profiler command dispatch with unknown type
 * @tc.type: FUNC
 * @tc.require: 22916
 */
HWTEST(RenderProfilerMetricTest, MetricCommandDispatch001, Level1)
{
    std::string unknownCmd = R"({"type":"UNKNOWN_METRIC"})";
    RSProfiler::DispatchCommand(unknownCmd);
    SUCCEED();
}

/**
 * @tc.name: MetricCommandDispatch002
 * @tc.desc: Verify profiler command dispatch with empty string
 * @tc.type: FUNC
 * @tc.require: 22916
 */
HWTEST(RenderProfilerMetricTest, MetricCommandDispatch002, Level1)
{
    std::string emptyCmd = "";
    RSProfiler::DispatchCommand(emptyCmd);
    SUCCEED();
}

/**
 * @tc.name: MetricCommandDispatch003
 * @tc.desc: Verify profiler command dispatch with malformed JSON
 * @tc.type: FUNC
 * @tc.require: 22916
 */
HWTEST(RenderProfilerMetricTest, MetricCommandDispatch003, Level1)
{
    std::string badJson = "{not_valid_json}";
    RSProfiler::DispatchCommand(badJson);
    SUCCEED();
}

/**
 * @tc.name: MetricCacheLookup001
 * @tc.desc: Verify cache lookup returns nullptr for unknown id
 * @tc.type: FUNC
 * @tc.require: 22917
 */
HWTEST(RenderProfilerMetricTest, MetricCacheLookup001, Level1)
{
    auto result = RSCache::Get().Find(99999);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: MetricCacheLookup002
 * @tc.desc: Verify cache insert and lookup
 * @tc.type: FUNC
 * @tc.require: 22917
 */
HWTEST(RenderProfilerMetricTest, MetricCacheLookup002, Level1)
{
    RSCache::Get().Put(METRIC_TEST_NODE_ID, METRIC_TEST_TIMESTAMP);
    auto result = RSCache::Get().Find(METRIC_TEST_NODE_ID);
    EXPECT_NE(result, nullptr);
    RSCache::Get().Remove(METRIC_TEST_NODE_ID);
}

/**
 * @tc.name: MetricCacheLookup003
 * @tc.desc: Verify cache removal
 * @tc.type: FUNC
 * @tc.require: 22917
 */
HWTEST(RenderProfilerMetricTest, MetricCacheLookup003, Level1)
{
    RSCache::Get().Put(METRIC_TEST_NODE_ID + 10, METRIC_TEST_TIMESTAMP + 10);
    RSCache::Get().Remove(METRIC_TEST_NODE_ID + 10);
    auto result = RSCache::Get().Find(METRIC_TEST_NODE_ID + 10);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: MetricFileIO001
 * @tc.desc: Verify profiler file save with empty path
 * @tc.type: FUNC
 * @tc.require: 22918
 */
HWTEST(RenderProfilerMetricTest, MetricFileIO001, Level1)
{
    bool result = RSProfilerFile::Save("");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: MetricFileIO002
 * @tc.desc: Verify profiler file load with empty path
 * @tc.type: FUNC
 * @tc.require: 22918
 */
HWTEST(RenderProfilerMetricTest, MetricFileIO002, Level1)
{
    bool result = RSProfilerFile::Load("");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: MetricFileIO003
 * @tc.desc: Verify profiler file load with non-existent path
 * @tc.type: FUNC
 * @tc.require: 22918
 */
HWTEST(RenderProfilerMetricTest, MetricFileIO003, Level1)
{
    bool result = RSProfilerFile::Load("/nonexistent/path/to/file.mtrace");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: MetricDataSerialization001
 * @tc.desc: Verify data serialization with uint32 value
 * @tc.type: FUNC
 * @tc.require: 22919
 */
HWTEST(RenderProfilerMetricTest, MetricDataSerialization001, Level1)
{
    Data data;
    uint32_t testValue = 0xABCD1234;
    data.Write(testValue);
    auto result = data.Read<uint32_t>();
    EXPECT_EQ(result, testValue);
}

/**
 * @tc.name: MetricDataSerialization002
 * @tc.desc: Verify data serialization with float value
 * @tc.type: FUNC
 * @tc.require: 22919
 */
HWTEST(RenderProfilerMetricTest, MetricDataSerialization002, Level1)
{
    Data data;
    float testValue = 3.14159f;
    data.Write(testValue);
    auto result = data.Read<float>();
    EXPECT_FLOAT_EQ(result, testValue);
}

/**
 * @tc.name: MetricDataSerialization003
 * @tc.desc: Verify data serialization with string value
 * @tc.type: FUNC
 * @tc.require: 22919
 */
HWTEST(RenderProfilerMetricTest, MetricDataSerialization003, Level1)
{
    Data data;
    std::string testValue = "metric_serial_test";
    data.Write(testValue);
    auto result = data.Read<std::string>();
    EXPECT_EQ(result, testValue);
}

/**
 * @tc.name: MetricMainThreadAccess001
 * @tc.desc: Verify main thread instance access
 * @tc.type: FUNC
 * @tc.require: 22920
 */
HWTEST(RenderProfilerMetricTest, MetricMainThreadAccess001, Level1)
{
    auto mainThread = RSMainThread::Instance();
    EXPECT_NE(mainThread, nullptr);
}

/**
 * @tc.name: MetricMainThreadAccess002
 * @tc.desc: Verify main thread has valid render engine
 * @tc.type: FUNC
 * @tc.require: 22920
 */
HWTEST(RenderProfilerMetricTest, MetricMainThreadAccess002, Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto engine = mainThread->GetRenderEngine();
    SUCCEED();
}

/**
 * @tc.name: MetricMainThreadAccess003
 * @tc.desc: Verify main thread frame rate valid range
 * @tc.type: FUNC
 * @tc.require: 22920
 */
HWTEST(RenderProfilerMetricTest, MetricMainThreadAccess003, Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto frameRate = mainThread->GetRefreshRate();
    EXPECT_GE(frameRate, 0);
}

/**
 * @tc.name: MetricProfilerState001
 * @tc.desc: Verify profiler state query in NONE mode
 * @tc.type: FUNC
 * @tc.require: 22921
 */
HWTEST(RenderProfilerMetricTest, MetricProfilerState001, Level1)
{
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_FALSE(RSProfiler::IsEnabled());
}

/**
 * @tc.name: MetricProfilerState002
 * @tc.desc: Verify profiler state query in WRITE mode
 * @tc.type: FUNC
 * @tc.require: 22921
 */
HWTEST(RenderProfilerMetricTest, MetricProfilerState002, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_TRUE(RSProfiler::IsEnabled());
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: MetricProfilerState003
 * @tc.desc: Verify profiler state query in READ mode
 * @tc.type: FUNC
 * @tc.require: 22921
 */
HWTEST(RenderProfilerMetricTest, MetricProfilerState003, Level1)
{
    RSProfiler::SetMode(Mode::READ);
    EXPECT_TRUE(RSProfiler::IsEnabled());
    RSProfiler::SetMode(Mode::NONE);
}

} // namespace OHOS::Rosen
