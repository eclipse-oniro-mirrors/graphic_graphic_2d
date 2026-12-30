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

#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "draw/surface.h"
#include "feature/distortion_correction/rs_distortion_correction.h"
#include "feature/mock/mock_dlsym.h"
#include "gtest/gtest.h"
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
constexpr float TEST_OFFSET = 10.0f;
constexpr uint32_t TRIANGLE_VERTEX_COUNT = 3;
// Mirror the file-scope constants in rs_distortion_correction.cpp.
constexpr size_t SHADER_CACHE_MAX_SIZE = 8;
constexpr size_t MAX_LOAD_ATTEMPTS = 4;
constexpr size_t MAX_PARAM_STREAM_SIZE = 8 * 1024;
constexpr size_t MAX_SKSL_LENGTH = 8 * 64 * 1024;
constexpr uint32_t MAX_UNIFORM_COUNT = 64;
constexpr uint32_t MAX_CHILD_COUNT = 8;
constexpr size_t MAX_IMAGE_PIXEL_BYTES = 64 * 1024 * 1024;
constexpr uint32_t MAX_VERTEX_COUNT = 1U << 16;
constexpr uint32_t MAX_INDEX_COUNT = 1U << 20;

// Self-contained SkSL for the shader success path; an intentionally broken source for the failure path.
const char* VALID_SKSL = "uniform float u0; half4 main(float2 p) { return half4(u0); }";
const char* INVALID_SKSL = "this is not valid sksl";

RSDistortionCorrectionManager& Manager()
{
    return RSDistortionCorrectionManager::Instance();
}

// Rebuild the plugin table with controllable entries so branches can be driven without a real plugin.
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

// Plugin-side tables backed by static state, mirroring the real plugin entry points (direct injection path).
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
static bool g_reenterQuery = false;
static bool g_paramUpdateHeldLock = false;
static bool g_queryDuringParamUpdate = false;
static bool g_queryResultDuringParamUpdate = false;
static bool g_exerciseHostCallbacks = false;
static bool g_hostCallbacksComplete = false;
static uint32_t g_lastProcWidth = 0;
static uint32_t g_lastProcHeight = 0;

static int32_t MockOnLoad(const RSP_HostAPI* hostApi)
{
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
        auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
        RSPaintFilterCanvas canvas(surface.get());
        Manager().ApplyDistortionCorrection(canvas, TEST_SCREEN_ID);
        g_paramUpdateHeldLock = true;
    }
    if (g_reenterQuery) {
        g_queryResultDuringParamUpdate = Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID);
        g_queryDuringParamUpdate = true;
    }
    return g_paramUpdateRet;
}

static bool IsHostCallbackTableComplete(const RSP_CanvasOps& ops)
{
    return ops.ctx != nullptr && ops.snapshot != nullptr && ops.clear != nullptr && ops.setMatrix != nullptr &&
        ops.drawImage != nullptr && ops.createTarget != nullptr && ops.beginPass != nullptr &&
        ops.endPass != nullptr && ops.releaseTarget != nullptr && ops.drawVertices != nullptr &&
        ops.createImage != nullptr && ops.releaseImage != nullptr && ops.createImageShader != nullptr &&
        ops.createRuntimeShader != nullptr && ops.drawShader != nullptr && ops.releaseShader != nullptr;
}

// Drives every host callback in the ops table so the whole host surface, including the pass-canvas
// branch of HostCanvasFor, the createImage/releaseImage lifecycle and the vertex path, is exercised.
static void ExerciseHostCallbacks(const RSP_CanvasOps& ops)
{
    if (!IsHostCallbackTableComplete(ops)) {
        return;
    }
    const float matrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
    ops.clear(ops.ctx, RS_PLUGIN_COLOR_BLACK);
    ops.setMatrix(ops.ctx, matrix);
    void* image = ops.snapshot(ops.ctx);
    if (image == nullptr) {
        return;
    }
    ops.drawImage(ops.ctx, image, 0.0f, 0.0f);

    const uint32_t pixels[4] = { 0xFF000000U, 0xFFFFFFFFU, 0xFF000000U, 0xFFFFFFFFU };
    void* created = ops.createImage(ops.ctx, 2, 2, pixels, 0, static_cast<uint32_t>(RS_PluginColorType::RGBA_8888));
    if (created != nullptr) {
        ops.drawImage(ops.ctx, created, 0.0f, 0.0f);
        ops.releaseImage(ops.ctx, created);
    }

    void* imageShader = ops.createImageShader(ops.ctx, image, static_cast<uint32_t>(RS_PluginTileMode::CLAMP),
        static_cast<uint32_t>(RS_PluginTileMode::CLAMP), matrix);
    if (imageShader != nullptr) {
        ops.releaseShader(ops.ctx, imageShader);
    }

    void* runtimeShader = ops.createRuntimeShader(ops.ctx, VALID_SKSL, nullptr, 0, nullptr, nullptr, 0);
    if (runtimeShader != nullptr) {
        ops.drawShader(ops.ctx, runtimeShader, TARGET_WIDTH_U, TARGET_HEIGHT_U);
        ops.releaseShader(ops.ctx, runtimeShader);
    }

    const float positions[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 10.0f, 0.0f, 0.0f, 10.0f };
    const float texCoords[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f };
    const uint16_t indices[TRIANGLE_VERTEX_COUNT] = { 0, 1, 2 };
    ops.drawVertices(ops.ctx, image, positions, texCoords, TRIANGLE_VERTEX_COUNT, indices, TRIANGLE_VERTEX_COUNT,
        0.0f, 0.0f);

    void* target = ops.createTarget(ops.ctx, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    if (target == nullptr) {
        return;
    }
    void* pass = ops.beginPass(ops.ctx, target);
    if (pass != nullptr) {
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
    g_reenterQuery = false;
    g_paramUpdateHeldLock = false;
    g_queryDuringParamUpdate = false;
    g_queryResultDuringParamUpdate = false;
    g_exerciseHostCallbacks = false;
    g_hostCallbacksComplete = false;
    g_lastProcWidth = 0;
    g_lastProcHeight = 0;
    g_dlopenNull = false;
    g_realpathNull = false;
    g_realpathUntrusted = false;
    g_pluginLoadSymbolNull = false;
    g_pluginUpdateSymbolNull = false;
    g_pluginProcSymbolNull = false;
    g_pluginQuerySymbolNull = false;
    g_pluginOnLoadRet = RS_PLUGIN_SUCCESS;
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;
    g_pluginProcRet = RS_PLUGIN_SUCCESS;
    g_pluginQueryRet = true;
    g_pluginOnLoadCount = 0;
    ResetLoadState();
}

void RSDistortionCorrectionTest::TearDown()
{
    Manager().CleanupHandles();
    Manager().enabledSnapshots_.clear();
    ResetLoadState();
    Manager().effectCache_.clear();
    Manager().effectCacheOrder_.clear();
    Manager().images_.clear();
    g_exerciseHostCallbacks = false;
    g_hostCallbacksComplete = false;
    g_dlopenNull = false;
    g_realpathNull = false;
    g_realpathUntrusted = false;
    g_pluginLoadSymbolNull = false;
    g_pluginUpdateSymbolNull = false;
    g_pluginProcSymbolNull = false;
    g_pluginQuerySymbolNull = false;
    g_pluginOnLoadRet = RS_PLUGIN_SUCCESS;
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;
    g_pluginProcRet = RS_PLUGIN_SUCCESS;
    g_pluginQueryRet = true;
    g_pluginOnLoadCount = 0;
}

/**
 * @tc.name: UpdateDistortionParamInvalidInput
 * @tc.desc: null data, an empty stream or an oversized stream is rejected before any plugin call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, UpdateDistortionParamInvalidInput, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, nullptr, PARAM_STREAM_SIZE));
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, 0));

    std::vector<uint8_t> oversized(MAX_PARAM_STREAM_SIZE + 1, 0);
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, oversized.data(), oversized.size()));
    EXPECT_EQ(g_paramUpdateCount, 0u);
}

/**
 * @tc.name: UpdateDistortionParamPluginUnavailable
 * @tc.desc: an unavailable plugin table fails the update without invoking renderParamUpdate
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
 * @tc.desc: the plugin return code decides success and the screen id is forwarded unchanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, UpdateDistortionParamResultPropagation, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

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
 * @tc.desc: an unavailable plugin short-circuits; otherwise the query result is returned and snapshotted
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
    EXPECT_TRUE(Manager().enabledSnapshots_[TEST_SCREEN_ID]);

    g_queryRet = false;
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    EXPECT_FALSE(Manager().enabledSnapshots_[TEST_SCREEN_ID]);
}

/**
 * @tc.name: EnabledSnapshotStoreAndLoad
 * @tc.desc: snapshots are written/read per screen and an unknown screen reads as false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, EnabledSnapshotStoreAndLoad, TestSize.Level1)
{
    Manager().StoreEnabledSnapshot(TEST_SCREEN_ID, true);
    EXPECT_TRUE(Manager().LoadEnabledSnapshot(TEST_SCREEN_ID));

    Manager().StoreEnabledSnapshot(TEST_SCREEN_ID, false);
    EXPECT_FALSE(Manager().LoadEnabledSnapshot(TEST_SCREEN_ID));

    EXPECT_FALSE(Manager().LoadEnabledSnapshot(TEST_SCREEN_ID + 1));
}

/**
 * @tc.name: IsDistortionCorrectionEnabledFallsBackToSnapshot
 * @tc.desc: while a param update holds the call lock, the render query falls back to the last snapshot
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, IsDistortionCorrectionEnabledFallsBackToSnapshot, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    // Prime a stored "enabled" snapshot.
    g_queryRet = true;
    EXPECT_TRUE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));

    g_reenterQuery = true;
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };
    EXPECT_TRUE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_TRUE(g_queryDuringParamUpdate);
    EXPECT_TRUE(g_queryResultDuringParamUpdate);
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
    EXPECT_EQ(g_procCount, 0u);
}

/**
 * @tc.name: IsTrustedPluginPathBranches
 * @tc.desc: only paths under the system prefix are trusted
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, IsTrustedPluginPathBranches, TestSize.Level1)
{
    EXPECT_TRUE(RSDistortionCorrectionManager::IsTrustedPluginPath("/system/lib64/x.so"));
    EXPECT_FALSE(RSDistortionCorrectionManager::IsTrustedPluginPath("/data/lib64/x.so"));
    EXPECT_FALSE(RSDistortionCorrectionManager::IsTrustedPluginPath(""));
}

/**
 * @tc.name: LoadPluginSuccessAndIdempotent
 * @tc.desc: a successful realpath/dlopen/dlsym/onLoad populates the table and later calls reuse it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginSuccessAndIdempotent, TestSize.Level1)
{
    ResetLoadState();

    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);

    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginRealpathFailed
 * @tc.desc: an unresolved plugin path leaves the plugin unavailable after one attempt
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginRealpathFailed, TestSize.Level1)
{
    ResetLoadState();
    g_realpathNull = true;

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginUntrustedPath
 * @tc.desc: a resolved path outside /system/ is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginUntrustedPath, TestSize.Level1)
{
    ResetLoadState();
    g_realpathUntrusted = true;

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);
}

/**
 * @tc.name: LoadPluginDlopenFailed
 * @tc.desc: dlopen failure leaves the plugin unavailable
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
        { &g_pluginLoadSymbolNull },
        { &g_pluginUpdateSymbolNull },
        { &g_pluginProcSymbolNull },
        { &g_pluginQuerySymbolNull },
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
 * @tc.name: LoadPluginReportsHostApiAndResolvesSymbols
 * @tc.desc: the host hands onLoad a versioned table carrying the log callback and resolves all symbols
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, LoadPluginReportsHostApiAndResolvesSymbols, TestSize.Level1)
{
    ResetLoadState();

    EXPECT_TRUE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(g_pluginOnLoadCount, 1u);
    EXPECT_NE(Manager().plugin_.onLoad, nullptr);
    EXPECT_NE(Manager().plugin_.renderParamUpdate, nullptr);
    EXPECT_NE(Manager().plugin_.distortionProc, nullptr);
    EXPECT_NE(Manager().plugin_.distortionQuery, nullptr);

    EXPECT_TRUE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    g_pluginQueryRet = false;
    EXPECT_FALSE(Manager().IsDistortionCorrectionEnabled(TEST_SCREEN_ID));
    g_pluginQueryRet = true;

    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };
    EXPECT_TRUE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    g_pluginParamUpdateRet = RS_PLUGIN_INVALID_PARAM;
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    g_pluginParamUpdateRet = RS_PLUGIN_SUCCESS;
}

/**
 * @tc.name: RetryPluginLoadBudget
 * @tc.desc: retries are bounded by MAX_LOAD_ATTEMPTS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, RetryPluginLoadBudget, TestSize.Level1)
{
    ResetLoadState();
    g_dlopenNull = true;
    const uint8_t payload[PARAM_STREAM_SIZE] = { 1, 2, 3, 4 };

    for (size_t attempt = 1; attempt <= MAX_LOAD_ATTEMPTS; attempt++) {
        EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
        EXPECT_EQ(Manager().loadAttempts_, attempt);
    }
    EXPECT_FALSE(Manager().UpdateDistortionParam(TEST_SCREEN_ID, payload, PARAM_STREAM_SIZE));
    EXPECT_EQ(Manager().loadAttempts_, MAX_LOAD_ATTEMPTS);
}

/**
 * @tc.name: RetryPluginLoadStopsWhenAvailable
 * @tc.desc: once available a retry is a no-op
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, RetryPluginLoadStopsWhenAvailable, TestSize.Level1)
{
    InstallPlugin(MakeAvailablePlugin());
    const size_t attemptsBefore = Manager().loadAttempts_;

    Manager().RetryPluginLoad();
    EXPECT_EQ(Manager().loadAttempts_, attemptsBefore);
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
 * @tc.desc: repeated snapshots within one proc call stay alive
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
 * @tc.name: HostCreateTargetGuards
 * @tc.desc: a canvas without a surface, a zero-sized or oversized target yields no handle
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
    constexpr uint32_t oversize = static_cast<uint32_t>(INT32_MAX) + 1U;
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateTarget(&canvas, oversize, TARGET_HEIGHT_U), nullptr);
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
 * @tc.name: HostCreateImageGuards
 * @tc.desc: null pixels, zero dimensions, unknown colorType, oversized payload and bad stride all fail
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateImageGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const uint32_t pixels[4] = { 0xFF000000U };

    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 2, nullptr, 0,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_8888)), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 0, 2, pixels, 0,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_8888)), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 0, pixels, 0,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_8888)), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 2, pixels, 0,
        static_cast<uint32_t>(RS_PluginColorType::UNKNOWN)), nullptr);
    // RGBA_F16 is 8 bytes/px; 8192*8192 pixels far exceed the 64 MiB budget.
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 8192, 8192, pixels, 0,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_F16)), nullptr);
    EXPECT_TRUE(Manager().images_.empty());
}

/**
 * @tc.name: HostCreateImageBadRowBytes
 * @tc.desc: a row stride smaller than the packed row or so large it overflows is rejected
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateImageBadRowBytes, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const uint32_t pixels[4] = { 0xFF000000U, 0xFFFFFFFFU, 0xFF000000U, 0xFFFFFFFFU };

    // 2x2 RGBA_8888 needs 8 bytes/row; 4 bytes is too small.
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 2, pixels, 4,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_8888)), nullptr);
    // A stride large enough that height * rowBytes overflows size_t.
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 2, pixels,
        std::numeric_limits<size_t>::max(), static_cast<uint32_t>(RS_PluginColorType::RGBA_8888)), nullptr);
    EXPECT_TRUE(Manager().images_.empty());
}

/**
 * @tc.name: HostCreateImageAndRelease
 * @tc.desc: a valid payload creates a cross-frame image and releaseImage removes it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateImageAndRelease, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const uint32_t pixels[4] = { 0xFF000000U, 0xFFFFFFFFU, 0xFF000000U, 0xFFFFFFFFU };

    void* image = RSDistortionCorrectionManager::HostCreateImage(&canvas, 2, 2, pixels, 0,
        static_cast<uint32_t>(RS_PluginColorType::RGBA_8888));
    ASSERT_NE(image, nullptr);
    EXPECT_EQ(Manager().images_.size(), 1u);
    EXPECT_TRUE(RSDistortionCorrectionManager::IsKnownImage(image));

    // CleanupHandles does not release createImage images; only releaseImage does.
    Manager().CleanupHandles();
    EXPECT_EQ(Manager().images_.size(), 1u);

    RSDistortionCorrectionManager::HostReleaseImage(&canvas, image);
    EXPECT_TRUE(Manager().images_.empty());
    EXPECT_FALSE(RSDistortionCorrectionManager::IsKnownImage(image));
}

/**
 * @tc.name: HostCreateRuntimeShaderGuards
 * @tc.desc: null or oversized sksl, too many uniforms/children are rejected before compiling
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateRuntimeShaderGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, nullptr, nullptr, 0,
        nullptr, nullptr, 0), nullptr);
    std::string longSksl(MAX_SKSL_LENGTH + 1, 'x');
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, longSksl.c_str(), nullptr, 0,
        nullptr, nullptr, 0), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, INVALID_SKSL, nullptr, 0,
        nullptr, nullptr, 0), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr,
        MAX_UNIFORM_COUNT + 1, nullptr, nullptr, 0), nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 0,
        nullptr, nullptr, MAX_CHILD_COUNT + 1), nullptr);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostCreateRuntimeShaderToleratesNullInputs
 * @tc.desc: a null uniform array or an invalid child is logged but the shader is still built
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateRuntimeShaderToleratesNullInputs, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    void* noUniforms = RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 1,
        nullptr, nullptr, 0);
    ASSERT_NE(noUniforms, nullptr);
    RSDistortionCorrectionManager::HostReleaseShader(&canvas, noUniforms);

    void* noChild = RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 0,
        nullptr, nullptr, 1);
    ASSERT_NE(noChild, nullptr);
    RSDistortionCorrectionManager::HostReleaseShader(&canvas, noChild);

    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostCreateRuntimeShaderAndRelease
 * @tc.desc: a valid sksl creates a handle carrying a built shader; release removes it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateRuntimeShaderAndRelease, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());

    void* handle = RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 0,
        nullptr, nullptr, 0);
    ASSERT_NE(handle, nullptr);
    EXPECT_NE(Manager().shaders_[handle]->shaderEffect, nullptr);

    RSDistortionCorrectionManager::HostReleaseShader(&canvas, handle);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostCreateImageShaderGuards
 * @tc.desc: an unknown image or a null matrix yields no handle
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateImageShaderGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float matrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };

    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImageShader(&canvas, nullptr, 0, 0, matrix), nullptr);

    void* image = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    ASSERT_NE(image, nullptr);
    EXPECT_EQ(RSDistortionCorrectionManager::HostCreateImageShader(&canvas, image, 0, 0, nullptr), nullptr);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostCreateImageShaderAndRelease
 * @tc.desc: a known image creates a shader handle that release removes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostCreateImageShaderAndRelease, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float matrix[RS_PLUGIN_MATRIX_SIZE] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };

    void* image = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    ASSERT_NE(image, nullptr);

    void* shader = RSDistortionCorrectionManager::HostCreateImageShader(&canvas, image,
        static_cast<uint32_t>(RS_PluginTileMode::CLAMP), static_cast<uint32_t>(RS_PluginTileMode::CLAMP), matrix);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(Manager().shaders_.size(), 1u);

    RSDistortionCorrectionManager::HostReleaseShader(&canvas, shader);
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostDrawShaderGuards
 * @tc.desc: an unknown shader or zero dimensions short-circuit without drawing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostDrawShaderGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const uint32_t saveCountBefore = canvas.GetSaveCount();

    RSDistortionCorrectionManager::HostDrawShader(&canvas, nullptr, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    EXPECT_EQ(canvas.GetSaveCount(), saveCountBefore);

    void* shader = RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 0,
        nullptr, nullptr, 0);
    ASSERT_NE(shader, nullptr);
    RSDistortionCorrectionManager::HostDrawShader(&canvas, shader, 0, TARGET_HEIGHT_U);
    EXPECT_EQ(canvas.GetSaveCount(), saveCountBefore);
    RSDistortionCorrectionManager::HostDrawShader(&canvas, shader, TARGET_WIDTH_U, TARGET_HEIGHT_U);
    EXPECT_EQ(canvas.GetSaveCount(), saveCountBefore);
    RSDistortionCorrectionManager::HostReleaseShader(&canvas, shader);
}

/**
 * @tc.name: HostDrawVerticesGuards
 * @tc.desc: an unknown image, null arrays, out-of-range counts or an out-of-range index fail
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostDrawVerticesGuards, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float positions[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 10.0f, 0.0f, 0.0f, 10.0f };
    const float texCoords[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f };
    const uint16_t indices[TRIANGLE_VERTEX_COUNT] = { 0, 1, 2 };

    void* image = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    ASSERT_NE(image, nullptr);

    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, nullptr, positions, texCoords,
        TRIANGLE_VERTEX_COUNT, indices, TRIANGLE_VERTEX_COUNT, 0.0f, 0.0f));
    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, nullptr, texCoords,
        TRIANGLE_VERTEX_COUNT, indices, TRIANGLE_VERTEX_COUNT, 0.0f, 0.0f));
    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, positions, texCoords,
        0, indices, TRIANGLE_VERTEX_COUNT, 0.0f, 0.0f));
    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, positions, texCoords,
        MAX_VERTEX_COUNT + 1, indices, TRIANGLE_VERTEX_COUNT, 0.0f, 0.0f));
    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, positions, texCoords,
        TRIANGLE_VERTEX_COUNT, indices, MAX_INDEX_COUNT + 1, 0.0f, 0.0f));
    // An index value that references a non-existent vertex (vertexCount is TRIANGLE_VERTEX_COUNT) is rejected.
    const uint16_t badIndices[TRIANGLE_VERTEX_COUNT] = { 0, 1, 5 };
    EXPECT_FALSE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, positions, texCoords,
        TRIANGLE_VERTEX_COUNT, badIndices, TRIANGLE_VERTEX_COUNT, 0.0f, 0.0f));
}

/**
 * @tc.name: HostDrawVerticesSuccess
 * @tc.desc: a valid mesh over a known image draws and restores the canvas stack
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostDrawVerticesSuccess, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(TEST_CANVAS_SIZE, TEST_CANVAS_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas canvas(surface.get());
    const float positions[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 10.0f, 0.0f, 0.0f, 10.0f };
    const float texCoords[2 * TRIANGLE_VERTEX_COUNT] = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f };
    const uint16_t indices[TRIANGLE_VERTEX_COUNT] = { 0, 1, 2 };
    const uint32_t saveCountBefore = canvas.GetSaveCount();

    void* image = RSDistortionCorrectionManager::HostSnapshot(&canvas);
    ASSERT_NE(image, nullptr);

    EXPECT_TRUE(RSDistortionCorrectionManager::HostDrawVertices(&canvas, image, positions, texCoords,
        TRIANGLE_VERTEX_COUNT, indices, TRIANGLE_VERTEX_COUNT, TEST_OFFSET, TEST_OFFSET));
    EXPECT_EQ(canvas.GetSaveCount(), saveCountBefore);
}

/**
 * @tc.name: EffectCacheHitAndMiss
 * @tc.desc: identical source is compiled once; the cache is bounded and evicts the oldest entry
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, EffectCacheHitAndMiss, TestSize.Level1)
{
    auto first = Manager().FindOrCreateEffect(VALID_SKSL);
    ASSERT_NE(first, nullptr);
    auto cached = Manager().FindOrCreateEffect(VALID_SKSL);
    EXPECT_EQ(first, cached);
    EXPECT_EQ(Manager().effectCache_.size(), 1u);

    EXPECT_EQ(Manager().FindOrCreateEffect(INVALID_SKSL), nullptr);
    EXPECT_EQ(Manager().effectCache_.size(), 1u);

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
 * @tc.desc: the real host table routes draws through every callback and releases handles afterwards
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

    EXPECT_EQ(g_procCount, 1u);
    EXPECT_EQ(g_lastProcWidth, static_cast<uint32_t>(TEST_CANVAS_SIZE));
    EXPECT_EQ(g_lastProcHeight, static_cast<uint32_t>(TEST_CANVAS_SIZE));
    EXPECT_TRUE(g_hostCallbacksComplete);
    EXPECT_EQ(Manager().passCanvas_, nullptr);
    EXPECT_TRUE(Manager().targets_.empty());
    EXPECT_TRUE(Manager().snapshots_.empty());
    EXPECT_TRUE(Manager().shaders_.empty());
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
    EXPECT_TRUE(canvas.GetTotalMatrix().IsIdentity());
}

/**
 * @tc.name: CleanupHandlesResetsAllState
 * @tc.desc: cleanup drops the pass canvas, snapshots, targets and shaders but keeps images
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
    void* shader = RSDistortionCorrectionManager::HostCreateRuntimeShader(&canvas, VALID_SKSL, nullptr, 0,
        nullptr, nullptr, 0);
    ASSERT_NE(shader, nullptr);
    Manager().passCanvas_ = &canvas;

    Manager().CleanupHandles();

    EXPECT_EQ(Manager().passCanvas_, nullptr);
    EXPECT_TRUE(Manager().snapshots_.empty());
    EXPECT_TRUE(Manager().targets_.empty());
    EXPECT_TRUE(Manager().shaders_.empty());
}

/**
 * @tc.name: HostLogForwardsToHilog
 * @tc.desc: the host log callback tolerates any input without throwing
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, HostLogForwardsToHilog, TestSize.Level1)
{
    EXPECT_NO_THROW(RSDistortionCorrectionManager::HostLog("RSDistortionCorrection", "unit test message"));
    EXPECT_NO_THROW(RSDistortionCorrectionManager::HostLog("", ""));
}

/**
 * @tc.name: GetPluginApiLoadsOnceOnFirstUse
 * @tc.desc: the first query spends the one-shot attempt and later queries never re-dlopen
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDistortionCorrectionTest, GetPluginApiLoadsOnceOnFirstUse, TestSize.Level1)
{
    ResetLoadState();
    g_dlopenNull = true;
    EXPECT_EQ(Manager().loadAttempts_, 0u);

    EXPECT_FALSE(Manager().IsDistortionCorrectionAvailable());
    EXPECT_EQ(Manager().loadAttempts_, 1u);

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
    EXPECT_EQ(MockOnLoad(nullptr), RS_PLUGIN_FAILURE);

    RSP_HostAPI hostApi = { RS_PLUGIN_API_VERSION, nullptr };
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_FAILURE);

    hostApi.log = &RSDistortionCorrectionManager::HostLog;
    g_onLoadRet = RS_PLUGIN_SUCCESS;
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_SUCCESS);
    g_onLoadRet = RS_PLUGIN_FAILURE;
    EXPECT_EQ(MockOnLoad(&hostApi), RS_PLUGIN_FAILURE);
}
} // namespace OHOS::Rosen