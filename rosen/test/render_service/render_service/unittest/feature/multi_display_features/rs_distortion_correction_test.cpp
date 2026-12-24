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

#include "gtest/gtest.h"

#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "draw/surface.h"
#include "feature/distortion_correction/rs_distortion_correction.h"
#include "feature/mock/mock_dlsym.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "screen_manager/screen_types.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr ScreenId TEST_SCREEN_ID = 1;
constexpr int32_t TEST_CANVAS_SIZE = 100;
constexpr uint32_t TARGET_WIDTH_U = 64;
constexpr uint32_t TARGET_HEIGHT_U = 32;
constexpr size_t PARAM_STREAM_SIZE = 4;
constexpr uint32_t SHADER_CACHE_MAX_SIZE = 8;
constexpr float TEST_OFFSET = 10.0f;
// Mirrors MAX_LOAD_ATTEMPTS in rs_distortion_correction.cpp (kept local because the constant is file-scope there)
constexpr size_t MAX_LOAD_ATTEMPTS_EXPECTED = 4;

// Valid SkSL used to exercise the shader path; an intentionally broken source exercises the failure path.
const char* VALID_SKSL = "uniform float u0; shader image; half4 main(float2 p) { return image.eval(p) * u0; }";
const char* INVALID_SKSL = "this is not valid sksl";

RSDistortionCorrectionManager& Manager()
{
    return RSDistortionCorrectionManager::Instance();
}

// Rebuild the plugin table with fully controllable entries so every branch can be driven without a real plugin.
void InstallPlugin(RSDistortionCorrectionManager::PluginApi api)
{
    Manager().plugin_ = api;
    Manager().loadAttempts_ = 1;
}

RSDistortionCorrectionManager::PluginApi MakeUnavailablePlugin()
{
    RSDistortionCorrectionManager::PluginApi api;
    api.available = false;
    return api;
}

void ResetLoadState()
{
    Manager().plugin_ = MakeUnavailablePlugin();
    Manager().loadAttempts_ = 0;
    Manager().CleanupHandles();
}
} // namespace

// Plugin-side function tables backed by static state, mirroring the real plugin entry points.
static int32_t g_onLoadRet = RS_PLUGIN_SUCCESS;
static int32_t g_paramUpdateRet = RS_PLUGIN_SUCCESS;
static int32_t g_procRet = RS_PLUGIN_SUCCESS;
static bool g_queryRet = true;
static uint64_t g_lastParamScreenId = 0;
static uint64_t g_lastQueryScreenId = 0;
static uint64_t g_lastProcScreenId = 0;
static size_t g_paramUpdateCount = 0;
static size_t g_procCount = 0;
static bool g_reenterParamUpdate = false;
static std::thread::id g_paramUpdateThreadId;
static bool g_paramUpdateHeldLock = false;
// When set, the mocked proc walks the host callback table handed over by ApplyDistortionCorrection.
static bool g_exerciseHostCallbacks = false;
static bool g_hostCallbacksComplete = false;
static uint32_t g_lastProcWidth = 0;
static uint32_t g_lastProcHeight = 0;

static int32_t MockOnLoad(const RSP_HostAPI* hostApi)
{
    // The host must always pass a valid API table carrying the log callback.
    if (hostApi == nullptr || hostApi->log == nullptr) {
        return RS_PLUGIN_FAILURE;
    }
    return g_onLoadRet;
}

static int32_t MockRenderParamUpdate(uint64_t screenId, const uint8_t* data, size_t size)
{
    g_paramUpdateCount++;
    g_lastParamScreenId = screenId;
    if (g_reenterParamUpdate) {
        // While the param update holds pluginCallMutex_, the render thread must skip instead of blocking.
        g_paramUpdateThreadId = std::this_thread::get_id();
        auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
        RSPaintFilterCanvas canvas(surface.get());
        Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
        g_paramUpdateHeldLock = true;
    }
    return g_paramUpdateRet;
}

// Drives every host callback with the table the host handed over, so the pass-canvas branch of
// HostCanvasFor and the offscreen pass lifecycle are exercised through the public entry point.
static void ExerciseHostCallbacks(const RSP_CanvasOps& ops)
{
    if (ops.ctx == nullptr || ops.snapshot == nullptr || ops.clear == nullptr || ops.setMatrix == nullptr ||
        ops.drawImage == nullptr || ops.createTarget == nullptr || ops.beginPass == nullptr ||
        ops.endPass == nullptr || ops.releaseTarget == nullptr) {
        return;
    }
    const float matrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
    ops.clear(ops.ctx, RS_PLUGIN_COLOR_BLACK);
    ops.setMatrix(ops.ctx, matrix);
    void* image = ops.snapshot(ops.ctx);
    if (image == nullptr) {
        return;
    }
    // No pass canvas yet, so the draw goes straight to the screen canvas.
    ops.drawImage(ops.ctx, image, 0.0f, 0.0f);
    void* target = ops.createTarget(ops.ctx, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    if (target == nullptr) {
        return;
    }
    void* pass = ops.beginPass(ops.ctx, target);
    if (pass != nullptr) {
        // With a pass canvas installed, HostCanvasFor must route the draw into the offscreen surface.
        ops.drawImage(ops.ctx, image, 0.0f, 0.0f);
        (void)ops.endPass(ops.ctx, target);
    }
    ops.releaseTarget(ops.ctx, target);
    g_hostCallbacksComplete = true;
}

static int32_t MockDistortionProc(const RSP_CanvasOps* ops, uint64_t screenId, uint32_t width, uint32_t height)
{
    g_procCount++;
    g_lastProcScreenId = screenId;
    g_lastProcWidth = width;
    g_lastProcHeight = height;
    if (g_exerciseHostCallbacks && ops != nullptr) {
        ExerciseHostCallbacks(*ops);
    }
    return g_procRet;
}

static bool MockDistortionQuery(uint64_t screenId)
{
    g_lastQueryScreenId = screenId;
    return g_queryRet;
}

static RSDistortionCorrectionManager::PluginApi MakeAvailablePlugin()
{
    RSDistortionCorrectionManager::PluginApi api;
    api.available = true;
    api.onLoad = &MockOnLoad;
    api.renderParamUpdate = &MockRenderParamUpdate;
    api.distortionProc = &MockDistortionProc;
    api.distortionQuery = &MockDistortionQuery;
    return api;
}

class RSDistortionCorrectionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSDistortionCorrectionTest::SetUpTestCase() {}

void RSDistortionCorrectionTest::TearDownTestCase() {}

void RSDistortionCorrectionTest::SetUp()
{
    g_onLoadRet = RS_PLUGIN_SUCCESS;
    g_paramUpdateRet = RS_PLUGIN_SUCCESS;
    g_procRet = RS_PLUGIN_SUCCESS;
    g_queryRet = true;
    g_lastParamScreenId = 0;
    g_lastQueryScreenId = 0;
    g_lastProcScreenId = 0;
    g_paramUpdateCount = 0;
    g_procCount = 0;
    g_reenterParamUpdate = false;
    g_paramUpdateHeldLock = false;
    g_exerciseHostCallbacks = false;
    g_hostCallbacksComplete = false;
    g_lastProcWidth = 0;
    g_lastProcHeight = 0;
    g_dlopenNull = false;
    g_pluginLoadSymbolNull = false;
    g_pluginUpdateSymbolNull = false;
    g_pluginProcSymbolNull = false;
    g_pluginQuerySymbolNull = false;
    g_pluginOnLoadRet = RS_PLUGIN_SUCCESS;
    g_pluginProcRet = RS_PLUGIN_SUCCESS;
    g_pluginQueryRet = true;
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;
    g_pluginOnLoadCount = 0;
    ResetLoadState();
}

void RSDistortionCorrectionTest::TearDown()
{
    Manager().CleanupHandles();
    ResetLoadState();
    Manager().effectCache_.clear();
    Manager().effectCacheOrder_.clear();
    g_exerciseHostCallbacks = false;
    g_hostCallbacksComplete = false;
    g_dlopenNull = false;
    g_pluginLoadSymbolNull = false;
    g_pluginUpdateSymbolNull = false;
    g_pluginProcSymbolNull = false;
    g_pluginQuerySymbolNull = false;
    g_pluginOnLoadRet = RS_PLUGIN_SUCCESS;
    g_pluginProcRet = RS_PLUGIN_SUCCESS;
    g_pluginQueryRet = true;
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;
}

/**
 * @tc.name: UpdateDistortionParamInvalidInput
 * @tc.desc: null data or an empty stream is rejected before any load attempt or plugin call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, UpdateDistortionParamInvalidInput, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, nullptr, PARAM_STREAM_SIZE));
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, 0));
    EXPECT_EQ(g_paramUpdateCount, 0u);
}

/**
 * @tc.name: UpdateDistortionParamPluginUnavailable
 * @tc.desc: when the plugin table is unavailable the update fails without invoking renderParamUpdate
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, UpdateDistortionParamPluginUnavailable, TestSize.Level1)
{
    InstallPlugin(MakeUnavailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_EQ(g_paramUpdateCount, 0u);
}

/**
 * @tc.name: UpdateDistortionParamResultPropagation
 * @tc.desc: the plugin return code decides success/failure and the screen id is forwarded unchanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, UpdateDistortionParamResultPropagation, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    g_paramUpdateRet = RS_PLUGIN_SUCCESS;
    EXPECT_TRUE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_EQ(g_paramUpdateCount, 1u);
    EXPECT_EQ(g_lastParamScreenId, static_cast<uint64_t>(TEST_SCREEN_ID));

    g_paramUpdateRet = RS_PLUGIN_INVALID_PARAM;
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_EQ(g_paramUpdateCount, 2u);
}

/**
 * @tc.name: IsDistortionCorrectionAvailableBranches
 * @tc.desc: availability mirrors the plugin table flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, IsDistortionCorrectionAvailableBranches, TestSize.Level1)
{
    InstallPlugin(MakeUnavailablePlugin());
    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());

    InstallPlugin(MakeAvailablePlugin());
    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
}

/**
 * @tc.name: IsDistortionCorrectionEnabledBranches
 * @tc.desc: unavailable plugin short-circuits without a query; otherwise the plugin result is returned
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, IsDistortionCorrectionEnabledBranches, TestSize.Level1)
{
    InstallPlugin(MakeUnavailablePlugin());
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    EXPECT_EQ(g_lastQueryScreenId, 0u);

    InstallPlugin(MakeAvailablePlugin());
    g_queryRet = true;
    EXPECT_TRUE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    EXPECT_EQ(g_lastQueryScreenId, static_cast<uint64_t>(TEST_SCREEN_ID));

    g_queryRet = false;
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
}

/**
 * @tc.name: ApplyDistortionCorrectionUnavailable
 * @tc.desc: an unavailable plugin skips distortionProc entirely
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, ApplyDistortionCorrectionUnavailable, TestSize.Level1)
{
    InstallPlugin(MakeUnavailablePlugin());
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
    EXPECT_EQ(g_procCount, 0u);
}

/**
 * @tc.name: ApplyDistortionCorrectionProcFailureAndSuccess
 * @tc.desc: the proc return value is tolerated and handles are released after every call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, ApplyDistortionCorrectionProcFailureAndSuccess, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    g_procRet = RS_PLUGIN_FAILURE;
    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
    EXPECT_EQ(g_procCount, 1u);
    EXPECT_EQ(g_lastProcScreenId, static_cast<uint64_t>(TEST_SCREEN_ID));

    g_procRet = RS_PLUGIN_SUCCESS;
    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
    EXPECT_EQ(g_procCount, 2u);
    EXPECT_TRUE(Manager().snapshots_.empty());
    EXPECT_TRUE(Manager().targets_.empty());
    EXPECT_TRUE(Manager().shaders_.empty());
    EXPECT_EQ(Manager().passCanvas_, nullptr);
}

/**
 * @tc.name: ApplyDistortionCorrectionSkipsWhenBusy
 * @tc.desc: a concurrent param update holding the call lock makes the render path skip the frame
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, ApplyDistortionCorrectionSkipsWhenBusy, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };
    g_reenterParamUpdate = true;

    EXPECT_TRUE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_TRUE(g_paramUpdateHeldLock);
    EXPECT_EQ(g_paramUpdateThreadId, std::this_thread::get_id());
    // The nested render call found the lock taken and returned without invoking distortionProc.
    EXPECT_EQ(g_procCount, 0u);
}

/**
 * @tc.name: LoadPluginSuccessAndIdempotent
 * @tc.desc: a successful dlopen/dlsym/onLoad populates the table and later calls reuse it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginSuccessAndIdempotent, TestSize.Level1)
{
    ResetLoadState();

    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);

    // A second call must not trigger another load attempt.
    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginDlopenFailed
 * @tc.desc: dlopen failure leaves the plugin unavailable after a single attempt
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginDlopenFailed, TestSize.Level1)
{
    ResetLoadState();
    g_dlopenNull = true;

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginMissingSymbol
 * @tc.desc: any missing exported symbol makes the whole table unavailable
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginMissingSymbol, TestSize.Level1)
{
    struct SymbolSwitch {
        bool* flag;
    };
    SymbolSwitch switches[] = {
        { &g_pluginLoadSymbolNull }, { &g_pluginUpdateSymbolNull },
        { &g_pluginProcSymbolNull }, { &g_pluginQuerySymbolNull },
    };
    for (auto& item : switches) {
        ResetLoadState();
        *item.flag = true;
        EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
        EXPECT_EQ(Manager().loadAttempts_, 1u);
        *item.flag = false;
    }
}

/**
 * @tc.name: LoadPluginOnLoadFailed
 * @tc.desc: a non-success onLoad result discards the table
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginOnLoadFailed, TestSize.Level1)
{
    ResetLoadState();
    g_pluginOnLoadRet = RS_PLUGIN_FAILURE;

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginReportsHostApiToOnLoad
 * @tc.desc: the host hands the plugin a versioned API table carrying the log callback; a successful load
 *           installs the resolved entry points so their results propagate through the public API
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginReportsHostApiToOnLoad, TestSize.Level1)
{
    ResetLoadState();

    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    // onLoad is called exactly once and only with a usable API table.
    EXPECT_EQ(g_pluginOnLoadCount, 1u);
    EXPECT_NE(Manager().plugin_.onLoad, nullptr);
    EXPECT_NE(Manager().plugin_.renderParamUpdate, nullptr);
    EXPECT_NE(Manager().plugin_.distortionProc, nullptr);
    EXPECT_NE(Manager().plugin_.distortionQuery, nullptr);

    // The mocked plugin reports "enabled" by default; flipping the switch flips the query result.
    EXPECT_TRUE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    g_pluginQueryRet = false;
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    g_pluginQueryRet = true;

    // Param update and proc return codes propagate through the loaded table.
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };
    EXPECT_TRUE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    g_pluginParamUpdateRet = RS_PLUGIN_INVALID_PARAM;
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;

    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    g_pluginProcRet = RS_PLUGIN_FAILURE;
    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
    EXPECT_EQ(Manager().passCanvas_, nullptr);
}

/**
 * @tc.name: LoadPluginFailureKeepsTableUnavailable
 * @tc.desc: a failed load leaves the whole table unusable so every entry point short-circuits
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginFailureKeepsTableUnavailable, TestSize.Level1)
{
    ResetLoadState();
    g_pluginOnLoadRet = RS_PLUGIN_FAILURE;

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(g_pluginOnLoadCount, 1u);
    EXPECT_EQ(Manager().plugin_.onLoad, nullptr);
    EXPECT_EQ(Manager().plugin_.renderParamUpdate, nullptr);
    EXPECT_EQ(Manager().plugin_.distortionProc, nullptr);
    EXPECT_EQ(Manager().plugin_.distortionQuery, nullptr);
}

/**
 * @tc.name: RetryPluginLoadBudget
 * @tc.desc: retries are bounded by MAX_LOAD_ATTEMPTS and stop once the plugin becomes available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, RetryPluginLoadBudget, TestSize.Level1)
{
    ResetLoadState();
    g_dlopenNull = true;
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    // Each update retries once until the budget is exhausted.
    for (size_t attempt = 1; attempt <= MAX_LOAD_ATTEMPTS_EXPECTED; attempt++) {
        EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
        EXPECT_EQ(Manager().loadAttempts_, attempt);
    }
    // Budget spent: further updates must not dlopen again.
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_EQ(Manager().loadAttempts_, MAX_LOAD_ATTEMPTS_EXPECTED);
}

/**
 * @tc.name: RetryPluginLoadStopsWhenAvailable
 * @tc.desc: once the plugin is available a retry is a no-op
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, RetryPluginLoadStopsWhenAvailable, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const size_t attemptsBefore = Manager().loadAttempts_;

    Manager().RetryPluginLoad();
    EXPECT_EQ(Manager().loadAttempts_, attemptsBefore);
    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
}

/**
 * @tc.name: HostSnapshotNoSurface
 * @tc.desc: a canvas without a surface yields no snapshot
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostSnapshotNoSurface, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    RSPaintFilterCanvas canvas(&drawingCanvas);
    EXPECT_EQ(canvas.GetSurface(), nullptr);

    EXPECT_EQ(RSDistortionCorrectionManager::HostSnapshot(&canvas), nullptr);
    EXPECT_TRUE(Manager().snapshots_.empty());
}

/**
 * @tc.name: HostSnapshotKeepsEveryImage
 * @tc.desc: repeated snapshots within one proc call stay alive so the first is not freed
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostSnapshotKeepsEveryImage, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    void* first = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    void* second = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_NE(first, second);
    EXPECT_EQ(Manager().snapshots_.size(), 2u);

    Manager().CleanupHandles();
    EXPECT_TRUE(Manager().snapshots_.empty());
}

/**
 * @tc.name: HostClearAndSetMatrix
 * @tc.desc: clear and matrix callbacks act on the owning canvas without a pass target
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostClearAndSetMatrix, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float matrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };

    // Leave a translation behind so the clear step is proven to act on the real canvas, not a copy.
    const float translateMatrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, TEST_OFFSET, 0.0f, 1.0f, TEST_OFFSET,
        0.0f, 0.0f, 1.0f };
    RSDistortionCorrectionManager::HostSetMatrix(&canvas, translateMatrix);
    ASSERT_FALSE(canvas.GetTotalMatrix().IsIdentity());

    RSDistortionCorrectionManager::HostClear(&canvas, RS_PLUGIN_COLOR_BLACK);
    EXPECT_TRUE(canvas.GetTotalMatrix().IsIdentity());

    // A scaling matrix must land on the owning canvas, not on a detached offscreen pass.
    const float scaleMatrix[RS_PLUGIN_MATRIX_SIZE] = { 2.0f, 0.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f, 0.0f, 1.0f };
    RSDistortionCorrectionManager::HostSetMatrix(&canvas, scaleMatrix);
    EXPECT_FALSE(canvas.GetTotalMatrix().IsIdentity());

    RSDistortionCorrectionManager::HostSetMatrix(&canvas, matrix);
    EXPECT_TRUE(canvas.GetTotalMatrix().IsIdentity());

    EXPECT_EQ(canvas.GetSurface(), surface.get());
    EXPECT_EQ(Manager().passCanvas_, nullptr);
}

/**
 * @tc.name: HostDrawImageGuards
 * @tc.desc: a null image is ignored; a valid image is drawn without attaching leftovers
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostDrawImageGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    auto image = surface->GetImageSnapshot();
    ASSERT_NE(image, nullptr);

    RSDistortionCorrectionManager::HostDrawImage(&canvas, nullptr, 0.0f, 0.0f);
    RSDistortionCorrectionManager::HostDrawImage(&canvas, image.get(), TEST_OFFSET, TEST_OFFSET);

    EXPECT_EQ(canvas.GetSurface(), surface.get());
    EXPECT_EQ(canvas.GetSaveCount(), 1);
}

/**
 * @tc.name: HostCreateTargetGuards
 * @tc.desc: a canvas without a surface or a zero-sized target yields no handle
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateTargetGuards, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    RSPaintFilterCanvas canvasWithoutSurface(&drawingCanvas);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateTarget(&canvasWithoutSurface, TARGET_WIDTH_U,
        TARGET_HEIGHT_U), nullptr);

    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateTarget(&canvas, 0, TARGET_HEIGHT_U), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateTarget(&canvas, TARGET_WIDTH_U, 0), nullptr);
    EXPECT_TRUE(Manager().targets_.empty());
}

/**
 * @tc.name: HostPassLifecycle
 * @tc.desc: createTarget/beginPass/endPass/releaseTarget drive the pass canvas and produce an image
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostPassLifecycle, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    // Unknown target handles are rejected by beginPass/endPass.
    EXPECT_EQ(RSDistortionCorrectionManager::HostBeginPass(&canvas, nullptr), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostEndPass(&canvas, nullptr), nullptr);

    void* target = RSDistortionCorrectionManager::HostCreateTarget(&canvas, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    ASSERT_NE(target, nullptr);
    EXPECT_EQ(Manager().targets_.size(), 1u);

    EXPECT_EQ(RSDistortionCorrectionManager::HostBeginPass(&canvas, target), target);
    EXPECT_NE(Manager().passCanvas_, nullptr);

    void* image = RSDistortionCorrectionManager::HostEndPass(&canvas, target);
    EXPECT_NE(image, nullptr);
    EXPECT_EQ(Manager().passCanvas_, nullptr);

    RSDistortionCorrectionManager::HostReleaseTarget(&canvas, target);
    EXPECT_TRUE(Manager().targets_.empty());
}

/**
 * @tc.name: HostCreateShaderGuards
 * @tc.desc: null sksl or an invalid shader source yields no handle
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateShaderGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateShader(&canvas, nullptr, nullptr, 0), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateShader(&canvas, INVALID_SKSL, nullptr, 0), nullptr);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostCreateShaderAndRelease
 * @tc.desc: a valid sksl creates a handle, stores uniforms only when provided, and release removes it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateShaderAndRelease, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float uniforms[1] = { 0.5f };

    void* noUniform = RSDistortionCorrectionManager::HostCreateShader(&canvas, VALID_SKSL, nullptr, 0);
    ASSERT_NE(noUniform, nullptr);
    EXPECT_TRUE(Manager().shaders_[noUniform]->uniforms.empty());

    void* withUniform = RSDistortionCorrectionManager::HostCreateShader(&canvas, VALID_SKSL, uniforms, 1);
    ASSERT_NE(withUniform, nullptr);
    EXPECT_EQ(Manager().shaders_[withUniform]->uniforms.size(), 1u);
    EXPECT_FLOAT_EQ(Manager().shaders_[withUniform]->uniforms[0], 0.5f);
    // Same source is served from the effect cache, so both handles share one effect.
    EXPECT_EQ(Manager().shaders_[noUniform]->effect, Manager().shaders_[withUniform]->effect);

    RSDistortionCorrectionManager::HostReleaseShader(&canvas, noUniform);
    RSDistortionCorrectionManager::HostReleaseShader(&canvas, withUniform);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostDrawImageWithShaderGuards
 * @tc.desc: any null handle short-circuits before building a shader
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostDrawImageWithShaderGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    auto image = surface->GetImageSnapshot();
    ASSERT_NE(image, nullptr);
    const float uniforms[1] = { 1.0f };
    void* shader = RSDistortionCorrectionManager::HostCreateShader(&canvas, VALID_SKSL, uniforms, 1);
    ASSERT_NE(shader, nullptr);

    RSDistortionCorrectionManager::HostDrawImageWithShader(&canvas, nullptr, shader, 0.0f, 0.0f);
    RSDistortionCorrectionManager::HostDrawImageWithShader(&canvas, image.get(), nullptr, 0.0f, 0.0f);
    RSDistortionCorrectionManager::HostDrawImageWithShader(&canvas, image.get(), shader, TEST_OFFSET, TEST_OFFSET);

    // The draw path is Save -> Translate -> Draw -> Restore, so the stack depth is unchanged afterwards.
    EXPECT_EQ(canvas.GetSaveCount(), 1);
    RSDistortionCorrectionManager::HostReleaseShader(&canvas, shader);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: EffectCacheHitAndMiss
 * @tc.desc: identical source is compiled once; the cache is bounded and evicts the oldest entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, EffectCacheHitAndMiss, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    auto first = Manager().FindOrCreateEffect(VALID_SKSL);
    ASSERT_NE(first, nullptr);
    auto cached = Manager().FindOrCreateEffect(VALID_SKSL);
    EXPECT_EQ(first, cached);
    EXPECT_EQ(Manager().effectCache_.size(), 1u);

    // An uncompilable source returns nullptr and is not cached.
    EXPECT_EQ(Manager().FindOrCreateEffect(INVALID_SKSL), nullptr);
    EXPECT_EQ(Manager().effectCache_.size(), 1u);

    // Fill beyond the cache budget; the size stays bounded.
    for (uint32_t i = 0; i <= SHADER_CACHE_MAX_SIZE; i++) {
        const std::string source = std::string("uniform float u0; half4 main(float2 p) { return half4(u0); }//") +
            std::to_string(i);
        Manager().FindOrCreateEffect(source);
    }
    EXPECT_LE(Manager().effectCache_.size(), SHADER_CACHE_MAX_SIZE);
    EXPECT_EQ(Manager().effectCache_.size(), Manager().effectCacheOrder_.size());
}

/**
 * @tc.name: ApplyDistortionCorrectionDrivesHostCallbacks
 * @tc.desc: the real host table handed to the plugin routes draws to the pass canvas once beginPass
 *           installs it, and every handle created during the call is released afterwards
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, ApplyDistortionCorrectionDrivesHostCallbacks, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    g_exerciseHostCallbacks = true;
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);

    // The proc ran with the canvas size and the whole callback chain completed.
    EXPECT_EQ(g_procCount, 1u);
    EXPECT_EQ(g_lastProcWidth, static_cast<uint32_t>(TEST_CANVAS_SIZE));
    EXPECT_EQ(g_lastProcHeight, static_cast<uint32_t>(TEST_CANVAS_SIZE));
    EXPECT_TRUE(g_hostCallbacksComplete);
    // CleanupHandles runs after the proc returns, so no handle may survive the call.
    EXPECT_EQ(Manager().passCanvas_, nullptr);
    EXPECT_TRUE(Manager().targets_.empty());
    EXPECT_TRUE(Manager().snapshots_.empty());
    // The screen canvas is restored by AutoCanvasRestore even after the pass redirected draws.
    EXPECT_EQ(canvas.GetSaveCount(), 1);
}

/**
 * @tc.name: ApplyDistortionCorrectionRestoresMatrix
 * @tc.desc: a proc that leaves a transform behind must not leak it to the next frame
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, ApplyDistortionCorrectionRestoresMatrix, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    g_exerciseHostCallbacks = true;
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const uint32_t saveCountBefore = canvas.GetSaveCount();

    Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);

    EXPECT_TRUE(g_hostCallbacksComplete);
    EXPECT_EQ(canvas.GetSaveCount(), saveCountBefore);
    EXPECT_EQ(Manager().passCanvas_, nullptr);
    // The host installs a pass canvas inside a saved layer; that layer must be unwound too, so the
    // canvas stack ends up exactly where it started and no matrix is left on the screen canvas.
    EXPECT_TRUE(canvas.GetTotalMatrix().IsIdentity());
}

/**
 * @tc.name: GetPluginApiLoadsOnceOnFirstUse
 * @tc.desc: the first query performs the single load attempt and a later query never re-dlopens
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, GetPluginApiLoadsOnceOnFirstUse, TestSize.Level1)
{
    ResetLoadState();
    g_dlopenNull = true;
    EXPECT_EQ(Manager().loadAttempts_, 0u);

    // A query on a never-loaded manager spends the one-shot attempt.
    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);

    // Further queries reuse the cached table and do not touch loadAttempts_.
    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: MockOnLoadRequiresHostApi
 * @tc.desc: the mocked plugin rejects a null host table, mirroring the real plugin contract
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, MockOnLoadRequiresHostApi, TestSize.Level1)
{
    // A null table is rejected outright.
    EXPECT_EQ(MockOnLoad(nullptr), RS_PLUGIN_FAILURE);
    // A table without the log callback is rejected too: the plugin would have no way to report.
    RSP_HostAPI hostApi = { RS_PLUGIN_API_VERSION, nullptr };
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_FAILURE);
    // A complete table is accepted and the plugin's own result is returned.
    hostApi.log = &RSDistortionCorrectionManager::HostLog;
    g_onLoadRet = RS_PLUGIN_SUCCESS;
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_SUCCESS);
    g_onLoadRet = RS_PLUGIN_FAILURE;
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_FAILURE);
}

/**
 * @tc.name: HostLogForwardsToHilog
 * @tc.desc: the host log callback is callable with a tag and message and never throws
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostLogForwardsToHilog, TestSize.Level1)
{
    // The callback is the only host entry the plugin gets for diagnostics; it must tolerate any input.
    EXPECT_NO_THROW(RSDistortionCorrectionManager::HostLog("RSDistortionCorrection", "unit test message"));
    EXPECT_NO_THROW(RSDistortionCorrectionManager::HostLog("", ""));
}

/**
 * @tc.name: CleanupHandlesResetsAllState
 * @tc.desc: cleanup drops the pass canvas, snapshots, targets and shaders
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, CleanupHandlesResetsAllState, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    RSDistortionCorrectionManager::HostSnapshot(&canvas);
    void* target = RSDistortionCorrectionManager::HostCreateTarget(&canvas, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    ASSERT_NE(target, nullptr);
    void* shader = RSDistortionCorrectionManager::HostCreateShader(&canvas, VALID_SKSL, nullptr, 0);
    ASSERT_NE(shader, nullptr);
    Manager().passCanvas_ = &canvas;

    Manager().CleanupHandles();

    EXPECT_EQ(Manager().passCanvas_, nullptr);
    EXPECT_TRUE(Manager().snapshots_.empty());
    EXPECT_TRUE(Manager().targets_.empty());
    EXPECT_TRUE(Manager().shaders_.empty());
}
} // namespace OHOS::Rosen
