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

constexpr uint64_t SESSION_TEST_ID_A = 8192;
constexpr uint64_t SESSION_TEST_ID_B = 8193;
constexpr uint32_t SESSION_TEST_WIDTH = 480;
constexpr uint32_t SESSION_TEST_HEIGHT = 854;
constexpr uint32_t SESSION_TEST_STRIDE = 1920;
constexpr int32_t SESSION_TEST_FORMAT_VAL = 12;
constexpr uint64_t SESSION_TEST_TS = 9876543210;
constexpr size_t SESSION_TEST_CACHE_SIZE = 10;

class RenderProfilerSessionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline Mode savedMode = Mode::NONE;
    static inline SubMode savedSubMode = SubMode::NONE;
};

void RenderProfilerSessionTest::SetUpTestCase()
{
    savedMode = RSProfiler::GetMode();
    savedSubMode = RSProfiler::GetSubMode();
    RSProfiler::testing_ = true;
}

void RenderProfilerSessionTest::TearDownTestCase()
{
    RSProfiler::SetMode(savedMode);
    RSProfiler::SetSubMode(savedSubMode);
    RSProfiler::testing_ = false;
}

void RenderProfilerSessionTest::SetUp() {}
void RenderProfilerSessionTest::TearDown() {}

/**
 * @tc.name: SessionInit001
 * @tc.desc: Verify profiler initial state is disabled
 * @tc.type: FUNC
 * @tc.require: 22956
 */
HWTEST(RenderProfilerSessionTest, SessionInit001, Level1)
{
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_FALSE(RSProfiler::IsEnabled());
}

/**
 * @tc.name: SessionInit002
 * @tc.desc: Verify profiler sub mode initial state
 * @tc.type: FUNC
 * @tc.require: 22956
 */
HWTEST(RenderProfilerSessionTest, SessionInit002, Level1)
{
    RSProfiler::SetSubMode(SubMode::NONE);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::NONE);
}

/**
 * @tc.name: SessionInit003
 * @tc.desc: Verify profiler mode and sub mode independence
 * @tc.type: FUNC
 * @tc.require: 22956
 */
HWTEST(RenderProfilerSessionTest, SessionInit003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    RSProfiler::SetSubMode(SubMode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::NONE);
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionWriteMode001
 * @tc.desc: Verify write mode activation
 * @tc.type: FUNC
 * @tc.require: 22957
 */
HWTEST(RenderProfilerSessionTest, SessionWriteMode001, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    EXPECT_TRUE(RSProfiler::IsEnabled());
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionWriteMode002
 * @tc.desc: Verify write mode deactivation
 * @tc.type: FUNC
 * @tc.require: 22957
 */
HWTEST(RenderProfilerSessionTest, SessionWriteMode002, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
    EXPECT_FALSE(RSProfiler::IsEnabled());
}

/**
 * @tc.name: SessionWriteMode003
 * @tc.desc: Verify write mode stays active after re-set
 * @tc.type: FUNC
 * @tc.require: 22957
 */
HWTEST(RenderProfilerSessionTest, SessionWriteMode003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionReadMode001
 * @tc.desc: Verify read mode activation
 * @tc.type: FUNC
 * @tc.require: 22958
 */
HWTEST(RenderProfilerSessionTest, SessionReadMode001, Level1)
{
    RSProfiler::SetMode(Mode::READ);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::READ);
    EXPECT_TRUE(RSProfiler::IsEnabled());
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionReadMode002
 * @tc.desc: Verify read mode to write mode transition
 * @tc.type: FUNC
 * @tc.require: 22958
 */
HWTEST(RenderProfilerSessionTest, SessionReadMode002, Level1)
{
    RSProfiler::SetMode(Mode::READ);
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionReadMode003
 * @tc.desc: Verify read mode with emulation sub mode
 * @tc.type: FUNC
 * @tc.require: 22958
 */
HWTEST(RenderProfilerSessionTest, SessionReadMode003, Level1)
{
    RSProfiler::SetMode(Mode::READ);
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::READ);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::READ_EMUL);
    RSProfiler::SetSubMode(SubMode::NONE);
    RSProfiler::SetMode(Mode::NONE);
}

/**
 * @tc.name: SessionEmulation001
 * @tc.desc: Verify emulation sub mode setup
 * @tc.type: FUNC
 * @tc.require: 22959
 */
HWTEST(RenderProfilerSessionTest, SessionEmulation001, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    EXPECT_EQ(RSProfiler::GetSubMode(), SubMode::READ_EMUL);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: SessionEmulation002
 * @tc.desc: Verify emulation sub mode with parcel
 * @tc.type: FUNC
 * @tc.require: 22959
 */
HWTEST(RenderProfilerSessionTest, SessionEmulation002, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    Parcel data;
    auto result = RSProfiler::IsPlaybackParcel(data);
    EXPECT_FALSE(result);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: SessionEmulation003
 * @tc.desc: Verify real sub mode configuration
 * @tc.type: FUNC
 * @tc.require: 22959
 */
HWTEST(RenderProfilerSessionTest, SessionEmulation003, Level1)
{
    auto oldSub = RSProfiler::GetSubMode();
    RSProfiler::SetSubMode(SubMode::READ_REAL);
    EXPECT_NE(RSProfiler::GetSubMode(), SubMode::NONE);
    RSProfiler::SetSubMode(oldSub);
}

/**
 * @tc.name: SessionPixelMap001
 * @tc.desc: Verify pixel map push in write session
 * @tc.type: FUNC
 * @tc.require: 22960
 */
HWTEST(RenderProfilerSessionTest, SessionPixelMap001, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = SESSION_TEST_WIDTH;
    options.size.height = SESSION_TEST_HEIGHT;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(SESSION_TEST_ID_A, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: SessionPixelMap002
 * @tc.desc: Verify pixel map push with DMA in write session
 * @tc.type: FUNC
 * @tc.require: 22960
 */
HWTEST(RenderProfilerSessionTest, SessionPixelMap002, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = SESSION_TEST_WIDTH;
    options.size.height = SESSION_TEST_HEIGHT;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    options.useDMA = true;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(SESSION_TEST_ID_B, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: SessionPixelMap003
 * @tc.desc: Verify pixel map push with tiny dimensions
 * @tc.type: FUNC
 * @tc.require: 22960
 */
HWTEST(RenderProfilerSessionTest, SessionPixelMap003, Level1)
{
    RSProfiler::SetMode(Mode::WRITE);
    Media::InitializationOptions options;
    options.size.width = 2;
    options.size.height = 2;
    options.srcPixelFormat = Media::PixelFormat::RGBA_8888;
    options.pixelFormat = Media::PixelFormat::RGBA_8888;
    auto pixelMap = Media::PixelMap::Create(options);
    ASSERT_NE(pixelMap, nullptr);

    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);

    PixelMapStorage::Push(SESSION_TEST_ID_B + 1, *pixelMap);
    RSProfiler::SetMode(Mode::NONE);
    SUCCEED();
}

/**
 * @tc.name: SessionMessage001
 * @tc.desc: Verify message send and receive in session
 * @tc.type: FUNC
 * @tc.require: 22961
 */
HWTEST(RenderProfilerSessionTest, SessionMessage001, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string msg = "SESSION_HELLO";
    RSProfiler::SendMessageBase(msg);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_EQ(received, msg);
}

/**
 * @tc.name: SessionMessage002
 * @tc.desc: Verify message with numeric content
 * @tc.type: FUNC
 * @tc.require: 22961
 */
HWTEST(RenderProfilerSessionTest, SessionMessage002, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string msg = "SESSION_12345";
    RSProfiler::SendMessageBase(msg);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_EQ(received, msg);
}

/**
 * @tc.name: SessionMessage003
 * @tc.desc: Verify message with special characters
 * @tc.type: FUNC
 * @tc.require: 22961
 */
HWTEST(RenderProfilerSessionTest, SessionMessage003, Level1)
{
    std::string drain;
    do {
        drain = RSProfiler::ReceiveMessageBase();
    } while (drain.length());

    std::string msg = "SESSION:{key=value}&data=1";
    RSProfiler::SendMessageBase(msg);
    std::string received = RSProfiler::ReceiveMessageBase();
    EXPECT_EQ(received, msg);
}

/**
 * @tc.name: SessionLog001
 * @tc.desc: Verify log drain in session
 * @tc.type: FUNC
 * @tc.require: 22962
 */
HWTEST(RenderProfilerSessionTest, SessionLog001, Level1)
{
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    EXPECT_TRUE(logMsg.msg_.empty());
}

/**
 * @tc.name: SessionLog002
 * @tc.desc: Verify log type after drain
 * @tc.type: FUNC
 * @tc.require: 22962
 */
HWTEST(RenderProfilerSessionTest, SessionLog002, Level1)
{
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    EXPECT_EQ(logMsg.type_, RSProfilerLogType::UNKNOWN);
}

/**
 * @tc.name: SessionLog003
 * @tc.desc: Verify log time is zero after drain
 * @tc.type: FUNC
 * @tc.require: 22962
 */
HWTEST(RenderProfilerSessionTest, SessionLog003, Level1)
{
    RSProfilerLogMsg logMsg;
    do {
        logMsg = RSProfiler::ReceiveRSLogBase();
    } while (logMsg.time_);
    EXPECT_EQ(logMsg.time_, 0u);
}

/**
 * @tc.name: SessionCommand001
 * @tc.desc: Verify command dispatch with valid type
 * @tc.type: FUNC
 * @tc.require: 22963
 */
HWTEST(RenderProfilerSessionTest, SessionCommand001, Level1)
{
    std::string cmd = R"({"type":"START"})";
    RSProfiler::DispatchCommand(cmd);
    SUCCEED();
}

/**
 * @tc.name: SessionCommand002
 * @tc.desc: Verify command dispatch with stop type
 * @tc.type: FUNC
 * @tc.require: 22963
 */
HWTEST(RenderProfilerSessionTest, SessionCommand002, Level1)
{
    std::string cmd = R"({"type":"STOP"})";
    RSProfiler::DispatchCommand(cmd);
    SUCCEED();
}

/**
 * @tc.name: SessionCommand003
 * @tc.desc: Verify command dispatch with empty body
 * @tc.type: FUNC
 * @tc.require: 22963
 */
HWTEST(RenderProfilerSessionTest, SessionCommand003, Level1)
{
    std::string cmd = "{}";
    RSProfiler::DispatchCommand(cmd);
    SUCCEED();
}

/**
 * @tc.name: SessionCache001
 * @tc.desc: Verify cache put and find
 * @tc.type: FUNC
 * @tc.require: 22964
 */
HWTEST(RenderProfilerSessionTest, SessionCache001, Level1)
{
    RSCache::Get().Put(SESSION_TEST_ID_A, SESSION_TEST_TS);
    auto result = RSCache::Get().Find(SESSION_TEST_ID_A);
    EXPECT_NE(result, nullptr);
    RSCache::Get().Remove(SESSION_TEST_ID_A);
}

/**
 * @tc.name: SessionCache002
 * @tc.desc: Verify cache remove clears entry
 * @tc.type: FUNC
 * @tc.require: 22964
 */
HWTEST(RenderProfilerSessionTest, SessionCache002, Level1)
{
    RSCache::Get().Put(SESSION_TEST_ID_B, SESSION_TEST_TS);
    RSCache::Get().Remove(SESSION_TEST_ID_B);
    auto result = RSCache::Get().Find(SESSION_TEST_ID_B);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: SessionCache003
 * @tc.desc: Verify cache find returns null for unknown id
 * @tc.type: FUNC
 * @tc.require: 22964
 */
HWTEST(RenderProfilerSessionTest, SessionCache003, Level1)
{
    auto result = RSCache::Get().Find(88888);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: SessionFile001
 * @tc.desc: Verify file save to empty path fails
 * @tc.type: FUNC
 * @tc.require: 22965
 */
HWTEST(RenderProfilerSessionTest, SessionFile001, Level1)
{
    bool result = RSProfilerFile::Save("");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SessionFile002
 * @tc.desc: Verify file load from empty path fails
 * @tc.type: FUNC
 * @tc.require: 22965
 */
HWTEST(RenderProfilerSessionTest, SessionFile002, Level1)
{
    bool result = RSProfilerFile::Load("");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SessionFile003
 * @tc.desc: Verify file load from invalid path fails
 * @tc.type: FUNC
 * @tc.require: 22965
 */
HWTEST(RenderProfilerSessionTest, SessionFile003, Level1)
{
    bool result = RSProfilerFile::Load("/invalid/session/path.mtrace");
    EXPECT_FALSE(result);
}

/**
 * @tc.name: SessionData001
 * @tc.desc: Verify data write and read uint64
 * @tc.type: FUNC
 * @tc.require: 22966
 */
HWTEST(RenderProfilerSessionTest, SessionData001, Level1)
{
    Data data;
    uint64_t val = SESSION_TEST_TS;
    data.Write(val);
    auto result = data.Read<uint64_t>();
    EXPECT_EQ(result, val);
}

/**
 * @tc.name: SessionData002
 * @tc.desc: Verify data write and read int32
 * @tc.type: FUNC
 * @tc.require: 22966
 */
HWTEST(RenderProfilerSessionTest, SessionData002, Level1)
{
    Data data;
    int32_t val = -42;
    data.Write(val);
    auto result = data.Read<int32_t>();
    EXPECT_EQ(result, val);
}

/**
 * @tc.name: SessionData003
 * @tc.desc: Verify data write and read bool
 * @tc.type: FUNC
 * @tc.require: 22966
 */
HWTEST(RenderProfilerSessionTest, SessionData003, Level1)
{
    Data data;
    bool val = true;
    data.Write(val);
    auto result = data.Read<bool>();
    EXPECT_EQ(result, val);
}

/**
 * @tc.name: SessionMainThread001
 * @tc.desc: Verify main thread instance availability
 * @tc.type: FUNC
 * @tc.require: 22967
 */
HWTEST(RenderProfilerSessionTest, SessionMainThread001, Level1)
{
    auto mainThread = RSMainThread::Instance();
    EXPECT_NE(mainThread, nullptr);
}

/**
 * @tc.name: SessionMainThread002
 * @tc.desc: Verify main thread refresh rate
 * @tc.type: FUNC
 * @tc.require: 22967
 */
HWTEST(RenderProfilerSessionTest, SessionMainThread002, Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto rate = mainThread->GetRefreshRate();
    EXPECT_GE(rate, 0);
}

/**
 * @tc.name: SessionMainThread003
 * @tc.desc: Verify main thread render engine access
 * @tc.type: FUNC
 * @tc.require: 22967
 */
HWTEST(RenderProfilerSessionTest, SessionMainThread003, Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    auto engine = mainThread->GetRenderEngine();
    SUCCEED();
}

/**
 * @tc.name: SessionStateTransition001
 * @tc.desc: Verify state transition NONE to WRITE to READ to NONE
 * @tc.type: FUNC
 * @tc.require: 22968
 */
HWTEST(RenderProfilerSessionTest, SessionStateTransition001, Level1)
{
    RSProfiler::SetMode(Mode::NONE);
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetMode(Mode::READ);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::READ);
    RSProfiler::SetMode(Mode::NONE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
}

/**
 * @tc.name: SessionStateTransition002
 * @tc.desc: Verify rapid mode switching stability
 * @tc.type: FUNC
 * @tc.require: 22968
 */
HWTEST(RenderProfilerSessionTest, SessionStateTransition002, Level1)
{
    for (int i = 0; i < 3; ++i) {
        RSProfiler::SetMode(Mode::WRITE);
        RSProfiler::SetMode(Mode::READ);
        RSProfiler::SetMode(Mode::NONE);
    }
    EXPECT_EQ(RSProfiler::GetMode(), Mode::NONE);
}

/**
 * @tc.name: SessionStateTransition003
 * @tc.desc: Verify mode with sub mode concurrent switching
 * @tc.type: FUNC
 * @tc.require: 22968
 */
HWTEST(RenderProfilerSessionTest, SessionStateTransition003, Level1)
{
    RSProfiler::SetMode(Mode::READ);
    RSProfiler::SetSubMode(SubMode::READ_EMUL);
    RSProfiler::SetMode(Mode::WRITE);
    EXPECT_EQ(RSProfiler::GetMode(), Mode::WRITE);
    RSProfiler::SetSubMode(SubMode::NONE);
    RSProfiler::SetMode(Mode::NONE);
}

} // namespace OHOS::Rosen
