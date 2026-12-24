/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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
#include "common/rs_occlusion_region.h"
#include "params/rs_screen_render_params.h"
#include "limit_number.h"
#include "surface_type.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSScreenRenderParamsTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static void DisplayTestInfo();
};

void RSScreenRenderParamsTest::SetUpTestCase() {}
void RSScreenRenderParamsTest::TearDownTestCase() {}
void RSScreenRenderParamsTest::SetUp() {}
void RSScreenRenderParamsTest::TearDown() {}
void RSScreenRenderParamsTest::DisplayTestInfo()
{
    return;
}

/**
 * @tc.name: OnSync001
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, OnSync001, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[2];
    std::unique_ptr<RSRenderParams> target = nullptr;
    RSScreenRenderParams params(id);
    params.OnSync(target);
    EXPECT_EQ(params.isMainAndLeashSurfaceDirty_, false);
}

/**
 * @tc.name: FixVirtualBuffer10Bit
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, FixVirtualBuffer10BitTest, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetFixVirtualBuffer10Bit(params.GetFixVirtualBuffer10Bit());
    EXPECT_EQ(params.needSync_, false);

    params.SetFixVirtualBuffer10Bit(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: ExistHWCNode
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, ExistHWCNodeTest, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetExistHWCNode(params.GetExistHWCNode());
    EXPECT_EQ(params.needSync_, false);

    params.SetExistHWCNode(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetHDRPresent
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetHDRPresent, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[5];
    RSScreenRenderParams params(id);
    params.SetHDRPresent(params.GetHDRPresent());
    EXPECT_EQ(params.needSync_, false);

    params.SetHDRPresent(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetHDRStatusChanged
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetHDRStatusChanged, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetHDRStatusChanged(params.IsHDRStatusChanged());
    EXPECT_EQ(params.needSync_, false);

    params.SetHDRStatusChanged(true);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetNewColorSpace
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetNewColorSpace, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[6];
    RSScreenRenderParams params(id);
    params.SetNewColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB);
    EXPECT_EQ(params.needSync_, false);

    params.SetNewColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_ADOBE_RGB);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: IsSkipColorSpaceConversion
 * @tc.desc: Test IsSkipColorSpaceConversion needs both the screen property and the NATIVE color gamut
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, IsSkipColorSpaceConversion, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[6];
    RSScreenRenderParams params(id);
    params.SetNewColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_NATIVE);
    params.screenProperty_.Set<ScreenPropertyType::SKIP_COLOR_SPACE_CONVERSION>(true);
    EXPECT_TRUE(params.IsSkipColorSpaceConversion());

    params.screenProperty_.Set<ScreenPropertyType::SKIP_COLOR_SPACE_CONVERSION>(false);
    EXPECT_FALSE(params.IsSkipColorSpaceConversion());

    params.screenProperty_.Set<ScreenPropertyType::SKIP_COLOR_SPACE_CONVERSION>(true);
    params.SetNewColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_DISPLAY_P3);
    EXPECT_FALSE(params.IsSkipColorSpaceConversion());
}

/**
 * @tc.name: SetDstColorSpace
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetDstColorSpace, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[6];
    RSScreenRenderParams params(id);
    params.SetDstColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB);
    EXPECT_EQ(params.needSync_, false);

    params.SetDstColorSpace(GraphicColorGamut::GRAPHIC_COLOR_GAMUT_ADOBE_RGB);
    EXPECT_EQ(params.GetDstColorSpace(), GraphicColorGamut::GRAPHIC_COLOR_GAMUT_ADOBE_RGB);
}

/**
 * @tc.name: SetNewPixelFormat
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetNewPixelFormat, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetNewPixelFormat(params.GetNewPixelFormat());
    EXPECT_EQ(params.needSync_, false);

    params.SetNewPixelFormat(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_BUTT);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: Fingerprint001
 * @tc.desc: test SetFingerprint and GetFingerprint
 * @tc.type: FUNC
 * @tc.require: issuesIB2QEK
 */
HWTEST_F(RSScreenRenderParamsTest, Fingerprint001, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[3];
    RSScreenRenderParams params(id);
    EXPECT_FALSE(params.GetFingerprint());

    params.SetFingerprint(true);
    EXPECT_TRUE(params.GetFingerprint());
}

/**
 * @tc.name: SetHasGlassFree3DLayer
 * @tc.desc: test SetHasGlassFree3DLayer and GetHasGlassFree3DLayer
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetHasGlassFree3DLayer, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    EXPECT_FALSE(params.GetHasGlassFree3DLayer());

    params.SetHasGlassFree3DLayer(params.GetHasGlassFree3DLayer());
    EXPECT_EQ(params.needSync_, false);

    params.SetHasGlassFree3DLayer(true);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_TRUE(params.GetHasGlassFree3DLayer());
}

/**
 * @tc.name: ResetVirtualExpandAccumulatedParams
 * @tc.desc: test ResetVirtualExpandAccumulatedParams can set target params to false
 * @tc.type: FUNC
 * @tc.require: issueICCV9N
 */
HWTEST_F(RSScreenRenderParamsTest, ResetVirtualExpandAccumulatedParams, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetAccumulatedDirty(true);
    ASSERT_TRUE(params.GetAccumulatedDirty());
    params.SetAccumulatedHdrStatusChanged(true);
    ASSERT_TRUE(params.GetAccumulatedHdrStatusChanged());
    params.ResetVirtualExpandAccumulatedParams();
    ASSERT_FALSE(params.GetAccumulatedDirty());
    ASSERT_FALSE(params.GetAccumulatedHdrStatusChanged());
}

/**
 * @tc.name: GetTargetSurfaceRenderNodeDrawable
 * @tc.desc: test result of Set/GetTargetSurfaceRenderNodeDrawable with invalid params
 * @tc.type: FUNC
 * @tc.require: issueIB2KBH
 */
HWTEST_F(RSScreenRenderParamsTest, GetTargetSurfaceRenderNodeDrawable, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetTargetSurfaceRenderNodeDrawable(std::weak_ptr<DrawableV2::RSRenderNodeDrawableAdapter>());
    EXPECT_TRUE(params.GetTargetSurfaceRenderNodeDrawable().expired());
}

/**
 * @tc.name: SetNeedForceUpdateHwcNodes
 * @tc.desc: test result of SetNeedForceUpdateHwcNodes
 * @tc.type: FUNC
 * @tc.require: issueIC0AQO
 */
HWTEST_F(RSScreenRenderParamsTest, SetNeedForceUpdateHwcNodes, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.needForceUpdateHwcNodes_ = false;
    params.SetNeedForceUpdateHwcNodes(true);
    ASSERT_TRUE(params.needForceUpdateHwcNodes_);
    params.SetNeedForceUpdateHwcNodes(false);
    ASSERT_FALSE(params.needForceUpdateHwcNodes_);
}

/**
 * @tc.name: SetForceFreeze
 * @tc.desc: test result of SetForceFreeze
 * @tc.type: FUNC
 * @tc.require: issueICQ74B
 */
HWTEST_F(RSScreenRenderParamsTest, SetForceFreeze, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    ASSERT_FALSE(params.GetForceFreeze());

    params.SetForceFreeze(false);
    ASSERT_FALSE(params.GetForceFreeze());

    params.SetForceFreeze(true);
    ASSERT_TRUE(params.GetForceFreeze());
}

/**
 * @tc.name: SetHasMirroredScreenChanged
 * @tc.desc: test result of SetHasMirroredScreenChanged
 * @tc.type: FUNC
 * @tc.require: issue20471
 */
HWTEST_F(RSScreenRenderParamsTest, SetHasMirroredScreenChanged, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    ASSERT_FALSE(params.GetHasMirroredScreenChanged());

    params.SetHasMirroredScreenChanged(true);
    ASSERT_TRUE(params.GetHasMirroredScreenChanged());

    params.SetHasMirroredScreenChanged(true);
    ASSERT_TRUE(params.GetHasMirroredScreenChanged());

    params.SetHasMirroredScreenChanged(false);
    ASSERT_FALSE(params.GetHasMirroredScreenChanged());

    params.SetHasMirroredScreenChanged(false);
    ASSERT_FALSE(params.GetHasMirroredScreenChanged());
}

/**
 * @tc.name: SetLogicalCameraRotationCorrection
 * @tc.desc: test result of SetLogicalCameraRotationCorrection
 * @tc.type: FUNC
 * @tc.require: issue
 */
HWTEST_F(RSScreenRenderParamsTest, SetLogicalCameraRotationCorrection, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    ASSERT_EQ(params.GetLogicalCameraRotationCorrection(), ScreenRotation::ROTATION_0);

    params.SetLogicalCameraRotationCorrection(ScreenRotation::ROTATION_90);
    ASSERT_EQ(params.GetLogicalCameraRotationCorrection(), ScreenRotation::ROTATION_90);
    params.SetLogicalCameraRotationCorrection(ScreenRotation::ROTATION_90);

    std::unique_ptr<RSRenderParams> target = nullptr;
    params.OnSync(target);
}

/**
 * @tc.name: HasForceHwcHdrSurface
 * @tc.desc:
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, HasForceHwcHdrSurfaceTest, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetHasForceHwcHdrSurface(params.GetHasForceHwcHdrSurface());
    EXPECT_EQ(params.needSync_, false);
    params.SetHasForceHwcHdrSurface(true);
    EXPECT_EQ(params.needSync_, true);
    EXPECT_EQ(params.GetHasForceHwcHdrSurface(), true);
}

/**
 * @tc.name: SetScreenRotationForDelegate_EqualRotation_True
 * @tc.desc: Test SetScreenRotationForDelegate when rotation equals old rotation (line 405 condition true)
 *           Branch: if (rotation == rotation_) -> true
 *           Should return early without setting needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetScreenRotationForDelegate_EqualRotation_True, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    ScreenRotation rotation = ScreenRotation::ROTATION_90;
    params.SetScreenRotationForDelegate(rotation);
    EXPECT_EQ(params.GetScreenRotationForDelegate(), rotation);

    params.needSync_ = false;
    params.SetScreenRotationForDelegate(rotation);
    EXPECT_EQ(params.GetScreenRotationForDelegate(), rotation);
    EXPECT_EQ(params.needSync_, false);
}

/**
 * @tc.name: SetScreenRotationForDelegate_DifferentRotation_False
 * @tc.desc: Test SetScreenRotationForDelegate when rotation differs from old rotation (line 405 condition false)
 *           Branch: if (rotation == rotation_) -> false
 *           Should update rotation and set needSync_
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSScreenRenderParamsTest, SetScreenRotationForDelegate_DifferentRotation_False, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    ScreenRotation rotation1 = ScreenRotation::ROTATION_90;
    ScreenRotation rotation2 = ScreenRotation::ROTATION_180;

    params.SetScreenRotationForDelegate(rotation1);
    EXPECT_EQ(params.GetScreenRotationForDelegate(), rotation1);
    EXPECT_EQ(params.needSync_, true);

    params.needSync_ = false;
    params.SetScreenRotationForDelegate(rotation2);
    EXPECT_EQ(params.GetScreenRotationForDelegate(), rotation2);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetVideoDimType_001
 * @tc.desc: Test SetVideoDimType with MODE_2D
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetVideoDimType_001, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_2D);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_2D);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_2D);
    EXPECT_EQ(params.needSync_, false);
}

/**
 * @tc.name: SetVideoDimType_002
 * @tc.desc: Test SetVideoDimType with VIDEO_DIM_TYPE_3D_SBS
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetVideoDimType_002, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetVideoDimType_003
 * @tc.desc: Test SetVideoDimType with VIDEO_DIM_TYPE_3D_TAB
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetVideoDimType_003, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_TAB);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_TAB);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetVideoDimType_004
 * @tc.desc: Test SetVideoDimType with sequential mode changes
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetVideoDimType_004, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_SBS);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_SBS);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_3D_TAB);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_3D_TAB);

    params.SetVideoDimType(VideoDimType::VIDEO_DIM_TYPE_2D);
    EXPECT_EQ(params.GetVideoDimType(), VideoDimType::VIDEO_DIM_TYPE_2D);
}

/**
 * @tc.name: SetUIMode3D_001
 * @tc.desc: Test SetUIMode3D with MODE_2D
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetUIMode3D_001, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_2D);

    params.SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_2D);
    EXPECT_EQ(params.needSync_, false);
}

/**
 * @tc.name: SetUIMode3D_002
 * @tc.desc: Test SetUIMode3D with MODE_SHUTTER_3D
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetUIMode3D_002, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetUIMode3D_003
 * @tc.desc: Test SetUIMode3D with MODE_GLASSESFREE_3D
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetUIMode3D_003, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(params.needSync_, true);
}

/**
 * @tc.name: SetUIMode3D_004
 * @tc.desc: Test SetUIMode3D with sequential mode changes
 * @tc.type: FUNC
 */
HWTEST_F(RSScreenRenderParamsTest, SetUIMode3D_004, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);

    params.SetUIMode3D(UIMode3D::MODE_SHUTTER_3D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_SHUTTER_3D);

    params.SetUIMode3D(UIMode3D::MODE_GLASSESFREE_3D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_GLASSESFREE_3D);

    params.SetUIMode3D(UIMode3D::MODE_2D);
    EXPECT_EQ(params.GetUIMode3D(), UIMode3D::MODE_2D);
}

/**
 * @tc.name: OnSyncHasPrivacyLayer
 * @tc.desc: test OnSync syncs hasPrivacyLayer_ to target
 * @tc.type: FUNC
 * @tc.require: issue26721
 */
HWTEST_F(RSScreenRenderParamsTest, OnSyncHasPrivacyLayer, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[0];
    RSScreenRenderParams params(id);
    params.SetHasPrivacyLayer(true);
    std::unique_ptr<RSRenderParams> target = std::make_unique<RSScreenRenderParams>(id);
    ASSERT_NE(target, nullptr);
    EXPECT_FALSE(static_cast<RSScreenRenderParams*>(target.get())->GetHasPrivacyLayer());
    params.OnSync(target);
    EXPECT_TRUE(static_cast<RSScreenRenderParams*>(target.get())->GetHasPrivacyLayer());
}

/**
 * @tc.name: WindowRecordFieldsOnSync
 * @tc.desc: Verify the window record display flag marks its own sync and OnSync copies it
 * @tc.type: FUNC
 * @tc.require: issues/26744
 */
HWTEST_F(RSScreenRenderParamsTest, WindowRecordFieldsOnSync, TestSize.Level1)
{
    constexpr NodeId id = TestSrc::limitNumber::Uint64[1];
    RSScreenRenderParams source(id);
    source.SetHasWindowRecordDisplay(true);
    EXPECT_TRUE(source.NeedSync());
    EXPECT_TRUE(source.HasWindowRecordDisplay());

    std::unique_ptr<RSRenderParams> target = std::make_unique<RSScreenRenderParams>(id);
    source.OnSync(target);
    auto targetParams = static_cast<RSScreenRenderParams*>(target.get());
    EXPECT_TRUE(targetParams->HasWindowRecordDisplay());

    // An unchanged flag does not mark the params for sync again.
    source.SetHasWindowRecordDisplay(true);
    EXPECT_FALSE(source.NeedSync());
}
} // namespace OHOS::Rosen