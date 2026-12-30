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

#include "drawable/rs_screen_render_node_drawable.h"
#include "feature/livedirect/rs_live_direct_screen_helper.h"
#include "feature/livedirect/rs_live_direct_types.h"
#include "gtest/gtest.h"
#include "params/rs_screen_render_params.h"
#include "pipeline/rs_screen_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

constexpr NodeId TEST_NODE_ID = 100001;
constexpr ScreenId TEST_SCREEN_ID = 1000;
constexpr int32_t EXIT_FRAME_COUNT = 3;

class RSLiveDirectScreenHelperTest : public testing::Test {
public:
    void SetUp() override
    {
        auto node = std::make_shared<RSScreenRenderNode>(TEST_NODE_ID, TEST_SCREEN_ID);
        drawable_ = std::shared_ptr<DrawableV2::RSScreenRenderNodeDrawable>(
            static_cast<DrawableV2::RSScreenRenderNodeDrawable *>(
                DrawableV2::RSScreenRenderNodeDrawable::OnGenerate(node)));
        params_ = std::make_shared<RSScreenRenderParams>(TEST_NODE_ID);
    }

    void TearDown() override
    {
        drawable_.reset();
        params_.reset();
    }

protected:
    std::shared_ptr<DrawableV2::RSScreenRenderNodeDrawable> drawable_;
    std::shared_ptr<RSScreenRenderParams> params_;
};

/**
 * @tc.name: HandleBufferLifecycle_CommitFlagTrue_SurfaceCreated
 * @tc.desc: When commit flag is true and surface is created, release surface.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, HandleBufferLifecycle_CommitFlagTrue_SurfaceCreated, TestSize.Level1)
{
    params_->SetLiveDirectMode(true);

    drawable_->surfaceCreated_ = true;
    ASSERT_TRUE(drawable_->IsSurfaceCreated());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());
}

/**
 * @tc.name: HandleBufferLifecycle_CommitFlagFalse_SurfaceNotCreated
 * @tc.desc: When commit flag is false and surface is not created, nothing is rebuilt here.
 *           Surface recreation is owned by RequestFrame/CreateLayer on the normal render path.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, HandleBufferLifecycle_CommitFlagFalse_SurfaceNotCreated, TestSize.Level1)
{
    params_->SetLiveDirectMode(false);

    drawable_->surfaceCreated_ = false;
    drawable_->surface_ = nullptr;
    ASSERT_FALSE(drawable_->IsSurfaceCreated());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());
    EXPECT_EQ(drawable_->surface_, nullptr);
}

/**
 * @tc.name: HandleBufferLifecycle_CommitFlagTrue_SurfaceNotCreated
 * @tc.desc: When commit flag is true but surface already released, no action needed.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, HandleBufferLifecycle_CommitFlagTrue_SurfaceNotCreated, TestSize.Level1)
{
    params_->SetLiveDirectMode(true);

    drawable_->surfaceCreated_ = false;
    ASSERT_FALSE(drawable_->IsSurfaceCreated());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());
}

/**
 * @tc.name: HandleBufferLifecycle_CommitFlagFalse_SurfaceCreated
 * @tc.desc: When commit flag is false and surface exists, normal rendering.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, HandleBufferLifecycle_CommitFlagFalse_SurfaceCreated, TestSize.Level1)
{
    params_->SetLiveDirectMode(false);

    drawable_->surfaceCreated_ = true;
    ASSERT_TRUE(drawable_->IsSurfaceCreated());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_TRUE(drawable_->IsSurfaceCreated());
}

/**
 * @tc.name: LiveDirectModeToggle
 * @tc.desc: SetLiveDirectMode(true) immediately sets the flag; HandleBufferLifecycle releases surface.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, LiveDirectModeToggle, TestSize.Level1)
{
    params_->SetLiveDirectMode(false);
    EXPECT_FALSE(params_->IsLiveDirectMode());

    drawable_->surfaceCreated_ = true;
    ASSERT_TRUE(drawable_->IsSurfaceCreated());
    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_TRUE(drawable_->IsSurfaceCreated());

    params_->SetLiveDirectMode(true);
    EXPECT_TRUE(params_->IsLiveDirectMode());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());
}

/**
 * @tc.name: ForceReleaseSurfaceClearsSurface
 * @tc.desc: Verify ForceReleaseSurface (via HandleBufferLifecycle) sets surfaceCreated_ to false.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, ForceReleaseSurfaceClearsSurface, TestSize.Level1)
{
    params_->SetLiveDirectMode(true);
    drawable_->surfaceCreated_ = true;
    ASSERT_TRUE(drawable_->IsSurfaceCreated());
    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());
}

/**
 * @tc.name: HandleBufferLifecycle_ExitDoesNotRebuildSurface
 * @tc.desc: After leaving live direct mode, HandleBufferLifecycle must not try to rebuild the surface.
 *           The rebuild used the already-cleared consumerListener_ and failed on every frame, which
 *           flooded the log. Recreation is left to RequestFrame/CreateLayer.
 * @tc.type: FUNC
 */
HWTEST_F(RSLiveDirectScreenHelperTest, HandleBufferLifecycle_ExitDoesNotRebuildSurface, TestSize.Level1)
{
    params_->SetLiveDirectMode(true);
    drawable_->surfaceCreated_ = true;
    ASSERT_TRUE(drawable_->IsSurfaceCreated());

    EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
    EXPECT_FALSE(drawable_->IsSurfaceCreated());

    // Exit live direct: repeated frames in this state must stay a no-op (no surface, no listener).
    params_->SetLiveDirectMode(false);
    for (int32_t i = 0; i < EXIT_FRAME_COUNT; ++i) {
        EXPECT_NO_FATAL_FAILURE(RSLiveDirectScreenHelper::HandleBufferLifecycle(*drawable_, *params_));
        EXPECT_FALSE(drawable_->IsSurfaceCreated());
        EXPECT_EQ(drawable_->surface_, nullptr);
        EXPECT_EQ(drawable_->consumerListener_, nullptr);
    }
}

} // namespace Rosen
} // namespace OHOS
