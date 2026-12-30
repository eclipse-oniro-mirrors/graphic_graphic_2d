/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "common/rs_common_tools.h"
#include "drawable/rs_drawable.h"
#include "drawable/rs_effect_drawable_utils.h"
#include "drawable/rs_filter_drawable.h"
#include "drawable/rs_misc_drawable.h"
#include "drawable/rs_property_drawable.h"
#include "drawable/rs_property_drawable_background.h"
#include "drawable/rs_property_drawable_foreground.h"
#include "effect/rs_render_blender_base.h"
#include "effect/rs_render_filter_base.h"
#include "pipeline/rs_effect_render_node.h"
#include "feature/uifirst/rs_drawable_updater.h"
#include "pipeline/rs_render_node.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_render_mesa_blur_filter.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::TemplateUtils;
namespace OHOS::Rosen {
class RSDrawableTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static void DisplayTestInfo();
    static inline std::weak_ptr<RSContext> context = {};
};

// Concrete drawable that does NOT override the memory-DFX hooks, so the base defaults are exercised.
class TestDefaultSizeDrawable : public RSDrawable {
public:
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override {}
    void OnSync() override {}
};

// Minimal concrete instantiation of the RSDrawableHelper<U> template so its GetStructSize override is callable.
class TestDrawableHelper : public RSDrawableHelper<int> {
public:
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override {}
    void OnSync() override {}
};

void RSDrawableTest::SetUpTestCase() {}
void RSDrawableTest::TearDownTestCase() {}
void RSDrawableTest::SetUp() {}
void RSDrawableTest::TearDown() {}

/**
 * @tc.name: CalculateDirtySlots
 * @tc.desc: Test CalculateDirtySlots
 * @tc.type:FUNC
 * @tc.require: issueI9QIQO
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlots, TestSize.Level1)
{
    NodeId id = 1;
    RSRenderNode node(id);
    RSDrawable::Vec drawableVec;
    std::optional<Vector4f> aiInvert = { Vector4f() };
    node.GetMutableRenderProperties().SetAiInvert(aiInvert);
    ASSERT_TRUE(node.GetRenderProperties().GetAiInvert());
    ModifierNG::ModifierDirtyTypes dirtyTypesNG;
    dirtyTypesNG.set(static_cast<int>(ModifierNG::RSModifierType::SHADOW), true);
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypesNG, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CHILDREN) != dirtySlots.end());
}

/**
 * @tc.name: UpdateDirtySlots
 * @tc.desc: Test UpdateDirtySlots
 * @tc.type:FUNC
 * @tc.require: issueI9QIQO
 */
HWTEST_F(RSDrawableTest, UpdateDirtySlots, TestSize.Level1)
{
    NodeId id = 1;
    RSRenderNode node(id);
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set();
    std::optional<Vector4f> aiInvert = { Vector4f() };
    node.GetMutableRenderProperties().SetAiInvert(aiInvert);
    std::unordered_set<RSDrawableSlot> dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    std::shared_ptr<RSShader> shader = RSShader::CreateRSShader();
    node.GetMutableRenderProperties().SetBackgroundShader(shader);
    for (auto i = static_cast<int8_t>(RSDrawableSlot::SAVE_ALL); i < static_cast<int8_t>(RSDrawableSlot::MAX); ++i) {
        drawableVec[i] = nullptr;
    }
    for (auto& [slot, drawable] : drawableVec) {
        drawable = DrawableV2::RSBackgroundShaderDrawable::OnGenerate(node);
        ASSERT_TRUE(drawable);
    }
    ASSERT_FALSE(RSDrawable::UpdateDirtySlots(node, drawableVec, dirtySlots));
    node.GetMutableRenderProperties().SetBackgroundShader(nullptr);
    ASSERT_TRUE(RSDrawable::UpdateDirtySlots(node, drawableVec, dirtySlots));

    NodeId idTwo = 2;
    RSRenderNode nodeTwo(idTwo);
    RSDrawable::Vec drawableVecTwo;
    ModifierNG::ModifierDirtyTypes dirtyTypesTwo;
    dirtyTypesTwo.set();
    std::unordered_set<RSDrawableSlot> dirtySlotsTwo = RSDrawable::CalculateDirtySlotsNG(dirtyTypesTwo, drawableVecTwo);
    for (int8_t i = 0; i < static_cast<int8_t>(RSDrawableSlot::MAX); i++) {
        drawableVecTwo[i] = nullptr;
    }
    ASSERT_TRUE(RSDrawable::UpdateDirtySlots(nodeTwo, drawableVecTwo, dirtySlotsTwo));
    nodeTwo.GetMutableRenderProperties().SetBackgroundColor(Color(255, 255, 255, 255));
    ASSERT_TRUE(RSDrawable::UpdateDirtySlots(nodeTwo, drawableVecTwo, dirtySlotsTwo));
}

namespace {
// Prepare slots for MESA fusion: a background filter slot and a negative pixel stretch filter.
void PrepareFuseReadySlots(RSRenderNode& node, RSDrawable::Vec& drawableVec)
{
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBackgroundBlurRadius(10.f); // 10.f: blur radius
    std::optional<Vector2f> greyPara = { Vector2f(1.f, 1.f) }; // 1.f: grey coef
    properties.SetGreyCoef(greyPara);
    properties.GetEffectProperties().GenerateBackgroundMaterialFuzedBlurFilter();
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        DrawableV2::RSBackgroundFilterDrawable::OnGenerate(node);
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    psFilter->Setter<PixelStretchLeftRenderTag>(-1.f); // -1.f: negative stretch
    psFilter->Setter<PixelStretchTopRenderTag>(-1.f);
    psFilter->Setter<PixelStretchRightRenderTag>(-1.f);
    psFilter->Setter<PixelStretchBottomRenderTag>(-1.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f)); // 100.f: bounds size
    drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
}

// Set the same MESA blur + negative pixel-stretch config that fuses on an ordinary node.
// Only touches properties/filters; the caller generates drawables via OnGenerate so the
// production factory path is exercised for whichever node type is under test.
void PrepareFusableEffectConfig(RSRenderNode& node)
{
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f)); // 100.f: bounds size
    properties.SetBackgroundBlurRadius(10.f); // 10.f: blur radius
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f); // -5.f: negative stretch
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
}
}

/**
 * @tc.name: FuzeDrawableSlotsWithoutSlots
 * @tc.desc: Fusion is skipped when no drawable slots are present.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsWithoutSlots, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    ASSERT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
}

/**
 * @tc.name: FuzeDrawableSlotsWithoutCoverageDrawable
 * @tc.desc: Fusion is skipped when only the background filter slot is present.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsWithoutCoverageDrawable, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
}

/**
 * @tc.name: FuzeDrawableSlotsWithoutPixelStretchFilter
 * @tc.desc: Fusion is skipped when the coverage slot has no pixel stretch filter.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsWithoutPixelStretchFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    auto stretchDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)] = stretchDrawable;
    ASSERT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(stretchDrawable->stagingSkipDraw_);
}

/**
 * @tc.name: FuzeDrawableSlotsFusedWithMesa
 * @tc.desc: Fusion succeeds with a MESA background filter and negative stretch.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsFusedWithMesa, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    PrepareFuseReadySlots(node, drawableVec);
    ASSERT_NE(drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)], nullptr);
    auto stretchDrawable = std::static_pointer_cast<DrawableV2::RSCoverageFilterDrawable>(
        drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)]);
    const bool fuzedEnabled = RSSystemProperties::GetMESABlurFuzedEnabled();
    EXPECT_EQ(RSDrawable::FuzeDrawableSlots(node, drawableVec), fuzedEnabled);
    EXPECT_EQ(stretchDrawable->stagingSkipDraw_, fuzedEnabled);
}

/**
 * @tc.name: FuzeDrawableSlotsWithUnsafeSlot
 * @tc.desc: Fusion is skipped when an unsafe slot exists between the two slots.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsWithUnsafeSlot, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    PrepareFuseReadySlots(node, drawableVec);
    drawableVec[static_cast<size_t>(RSDrawableSlot::COLOR_FILTER)] =
        std::make_shared<DrawableV2::RSColorFilterDrawable>();
    ASSERT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
}

/**
 * @tc.name: CanFusePixelStretchWithoutSlots
 * @tc.desc: Fusion is not allowed when no slots are present.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, CanFusePixelStretchWithoutSlots, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ASSERT_TRUE(drawableVec.empty());
    ASSERT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));
    // Querying an empty slot map must not create any slot.
    EXPECT_TRUE(drawableVec.empty());

    // An unrelated slot alone (no background/coverage filter) is not fusable either.
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    EXPECT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));
    EXPECT_EQ(drawableVec.size(), 1u);
}

/**
 * @tc.name: CanFusePixelStretchWithBackgroundOnly
 * @tc.desc: Fusion is not allowed when only the background filter slot is present.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, CanFusePixelStretchWithBackgroundOnly, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));
}

/**
 * @tc.name: CanFusePixelStretchWithCoverageSlot
 * @tc.desc: Fusion is allowed when both slots are present and adjacent.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, CanFusePixelStretchWithCoverageSlot, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_TRUE(RSDrawable::CanFusePixelStretch(drawableVec));
}

/**
 * @tc.name: CanFusePixelStretchWithUnsafeSlot
 * @tc.desc: Fusion is not allowed when an unsafe slot exists between the two slots.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, CanFusePixelStretchWithUnsafeSlot, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    drawableVec[static_cast<size_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));
}

/**
 * @tc.name: ResetPixelStretchSlotWithoutDrawable
 * @tc.desc: ResetPixelStretchSlot is a no-op when the coverage slot is empty.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, ResetPixelStretchSlotWithoutDrawable, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    ASSERT_EQ(drawableVec.size(), 1u);

    RSDrawable::ResetPixelStretchSlot(node, drawableVec);
    // No coverage slot is created and the unrelated drawable keeps its identity.
    EXPECT_EQ(drawableVec.count(static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)), 0u);
    EXPECT_EQ(drawableVec.size(), 1u);
    EXPECT_EQ(drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)], bgDrawable);
}

/**
 * @tc.name: ResetPixelStretchSlotSetsFusedSkip
 * @tc.desc: ResetPixelStretchSlot marks the coverage drawable as fused-skipped.
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrawableTest, ResetPixelStretchSlotSetsFusedSkip, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    drawableVec[static_cast<size_t>(RSDrawableSlot::COVERAGE_FILTER)] = drawable;
    RSDrawable::ResetPixelStretchSlot(node, drawableVec);
    EXPECT_TRUE(drawable->stagingSkipDraw_);
}

/**
 * @tc.name: UpdateSaveRestore001
 * @tc.desc: Test UpdateSaveRestore
 * @tc.type:FUNC
 * @tc.require: issueI9QIQO
 */
HWTEST_F(RSDrawableTest, UpdateSaveRestore001, TestSize.Level1)
{
    NodeId id = 1;
    RSEffectRenderNode node(id);
    RSDrawable::Vec drawableVec;
    uint8_t drawableVecStatus = 0;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    auto& properties = node.GetMutableRenderProperties();
    properties.clipToBounds_ = true;
    RectF rect = {1.0, 2.0, 3.0, 4.0};
    properties.clipRRect_ = std::make_unique<RRect>(rect, 1.0, 2.0);
    auto path = std::make_shared<RSPath>();
    properties.SetClipBounds(path);
    properties.GetEffectProperties().GetBlenderEffect().colorBlendMode_ = 1;
    properties.SetNGBlender(RSNGRenderBlenderBase::Create(RSNGEffectType::BRIGHTNESS_BLENDER));

    drawableVecStatus = 49;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 1);
    drawableVecStatus = 8;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 1);

    node.GetMutableRenderProperties().SetUseEffect(true);
    std::shared_ptr<RSDrawable> drawable = DrawableV2::RSUseEffectDrawable::OnGenerate(node);
    drawableVec[static_cast<size_t>(RSDrawableSlot::CONTENT_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BG_PROPERTIES_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::FG_PROPERTIES_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::TRANSITION_PROPERTIES_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::EXTRA_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 63);
    drawableVecStatus = 53;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 63);
    drawableVecStatus = 51;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 63);
    drawableVecStatus = 49;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 63);
    drawableVecStatus = 8;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 63);
}

/**
 * @tc.name: UpdateSaveRestore002
 * @tc.desc: Test UpdateSaveRestore
 * @tc.type:FUNC
 * @tc.require: issueI9QIQO
 */
HWTEST_F(RSDrawableTest, UpdateSaveRestore002, TestSize.Level1)
{
    NodeId id = 1;
    RSEffectRenderNode node(id);
    RSDrawable::Vec drawableVec;
    node.GetMutableRenderProperties().SetUseEffect(true);
    uint8_t drawableVecStatus = 2;
    std::shared_ptr<RSDrawable> drawable = DrawableV2::RSUseEffectDrawable::OnGenerate(node);
    drawableVec[static_cast<size_t>(RSDrawableSlot::CONTENT_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 48);
    drawableVec[static_cast<size_t>(RSDrawableSlot::CONTENT_BEGIN)] = nullptr;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BG_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 42);
    drawableVec[static_cast<size_t>(RSDrawableSlot::BG_PROPERTIES_BEGIN)] = nullptr;
    drawableVec[static_cast<size_t>(RSDrawableSlot::FG_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 36);
    drawableVec[static_cast<size_t>(RSDrawableSlot::FG_PROPERTIES_BEGIN)] = nullptr;
    drawableVec[static_cast<size_t>(RSDrawableSlot::TRANSITION_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 32);
    drawableVec[static_cast<size_t>(RSDrawableSlot::TRANSITION_PROPERTIES_BEGIN)] = nullptr;
    drawableVec[static_cast<size_t>(RSDrawableSlot::EXTRA_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 32);
    drawableVec[static_cast<size_t>(RSDrawableSlot::CONTENT_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::BG_PROPERTIES_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::FG_PROPERTIES_BEGIN)] = drawable;
    drawableVec[static_cast<size_t>(RSDrawableSlot::TRANSITION_PROPERTIES_BEGIN)] = drawable;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_EQ(drawableVecStatus, 62);
}


class HasBufferTestNode : public RSRenderNode {
public:
    explicit HasBufferTestNode(NodeId id) : RSRenderNode(id) {}
    bool HasClientRenderBuffer() const override
    {
        return hasBuffer_;
    }
    bool hasBuffer_ = false;
};

/**
 * @tc.name: CalculateDrawableVecStatus_HasClientRenderBuffer
 * @tc.desc: Test CalculateDrawableVecStatus sets FRAME_NOT_EMPTY when HasClientRenderBuffer is true
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDrawableVecStatus_HasClientRenderBuffer, TestSize.Level1)
{
    NodeId id = 1;
    HasBufferTestNode node(id);
    RSDrawable::Vec drawableVec;
    uint8_t drawableVecStatus = 0;
    node.hasBuffer_ = true;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_TRUE(drawableVecStatus & DrawableVecStatus::FRAME_NOT_EMPTY);
    ASSERT_TRUE(drawableVecStatus & DrawableVecStatus::NODE_NOT_EMPTY);
}

/**
 * @tc.name: CalculateDrawableVecStatus_NoBuffer
 * @tc.desc: Test CalculateDrawableVecStatus does not set FRAME_NOT_EMPTY when no content and node has no buffer
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDrawableVecStatus_NoBuffer, TestSize.Level1)
{
    NodeId id = 1;
    HasBufferTestNode node(id);
    RSDrawable::Vec drawableVec;
    uint8_t drawableVecStatus = 0;
    node.hasBuffer_ = false;
    RSDrawable::UpdateSaveRestore(node, drawableVec, drawableVecStatus);
    ASSERT_FALSE(drawableVecStatus & DrawableVecStatus::FRAME_NOT_EMPTY);
}
/**
 * @tc.name: CalculateDirtySlotsNG_Bounds
 * @tc.desc: Test CalculateDirtySlotsNG with BOUNDS dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_Bounds, TestSize.Level1)
{
    NodeId id = 1;
    RSRenderNode node(id);
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::MASK)] = std::make_shared<DrawableV2::RSSaveDrawable>(
        std::make_shared<uint32_t>(0));
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::BOUNDS));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CLIP_TO_BOUNDS) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::MASK) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_ClipToBounds
 * @tc.desc: Test CalculateDirtySlotsNG with CLIP_TO_BOUNDS dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_ClipToBounds, TestSize.Level1)
{
    NodeId id = 1;
    RSRenderNode node(id);
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BORDER)] = std::make_shared<DrawableV2::RSSaveDrawable>(
        std::make_shared<uint32_t>(0));
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::CLIP_TO_BOUNDS));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CLIP_TO_BOUNDS) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BORDER) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_Frame
 * @tc.desc: Test CalculateDirtySlotsNG with FRAME dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_Frame, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::FRAME));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FRAME_OFFSET) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CONTENT_STYLE) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FOREGROUND_STYLE) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_CompositingFilter
 * @tc.desc: Test CalculateDirtySlotsNG with COMPOSITING_FILTER dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_CompositingFilter, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::COMPOSITING_FILTER));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::LIGHT_UP_EFFECT) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BINARIZATION) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::DYNAMIC_DIM) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::COLOR_FILTER) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_EnvForegroundColor
 * @tc.desc: Test CalculateDirtySlotsNG with ENV_FOREGROUND_COLOR dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_EnvForegroundColor, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::ENV_FOREGROUND_COLOR));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::ENV_FOREGROUND_COLOR) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::ENV_FOREGROUND_COLOR_STRATEGY) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_ClipToFrame
 * @tc.desc: Test CalculateDirtySlotsNG with CLIP_TO_FRAME dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_ClipToFrame, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::CLIP_TO_FRAME));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CLIP_TO_FRAME) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CUSTOM_CLIP_TO_FRAME) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FRAME_OFFSET) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CONTENT_STYLE) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FOREGROUND_STYLE) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_SpatialEffect
 * @tc.desc: Test CalculateDirtySlotsNG with SPATIAL_EFFECT dirty type
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_SpatialEffect, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::SPATIAL_EFFECT));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::SPATIAL_EFFECT) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::MATERIAL_SHADER) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_BorderExpansion
 * @tc.desc: Test CalculateDirtySlotsNG expands BORDER to border dirty types
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_BorderExpansion, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_COLOR)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::BORDER));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BORDER) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BACKGROUND_COLOR) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_ForegroundFilterExpansion
 * @tc.desc: Test CalculateDirtySlotsNG expands FOREGROUND_FILTER to RESTORE_FOREGROUND_FILTER
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_ForegroundFilterExpansion, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::FOREGROUND_FILTER));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FOREGROUND_FILTER) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::RESTORE_FOREGROUND_FILTER) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_CoverageFilterExpansion
 * @tc.desc: Test CalculateDirtySlotsNG expands COVERAGE_FILTER to stretch dirty types
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_CoverageFilterExpansion, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::COVERAGE_FILTER));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::COVERAGE_FILTER) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BACKGROUND_FILTER) != dirtySlots.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_BackgroundFilterExpansion
 * @tc.desc: Test CalculateDirtySlotsNG expands BACKGROUND_FILTER to bgfilter dirty types
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_BackgroundFilterExpansion, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::BACKGROUND_FILTER));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::BACKGROUND_FILTER) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::COVERAGE_FILTER) != dirtySlots.end());
}

/**
 * @tc.name: UpdateDirtySlots_CHILDREN_EraseTest
 * @tc.desc: Test UpdateDirtySlots erases CHILDREN slot when it is null
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, UpdateDirtySlots_CHILDREN_EraseTest, TestSize.Level1)
{
    NodeId id = 1;
    RSRenderNode node(id);
    RSDrawable::Vec drawableVec;
    std::unordered_set<RSDrawableSlot> dirtySlots;
    dirtySlots.insert(RSDrawableSlot::CHILDREN);
    drawableVec[static_cast<int8_t>(RSDrawableSlot::CHILDREN)] = nullptr;
    ASSERT_TRUE(RSDrawable::UpdateDirtySlots(node, drawableVec, dirtySlots));
    ASSERT_FALSE(drawableVec.find(static_cast<int8_t>(RSDrawableSlot::CHILDREN)) != drawableVec.end());
}

/**
 * @tc.name: CalculateDirtySlotsNG_MultipleDirtyTypes
 * @tc.desc: Test CalculateDirtySlotsNG with multiple dirty types set
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CalculateDirtySlotsNG_MultipleDirtyTypes, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::BOUNDS));
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::FRAME));
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::SHADOW));
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::COMPOSITING_FILTER));
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::ENV_FOREGROUND_COLOR));
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::SPATIAL_EFFECT));
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::CLIP_TO_BOUNDS) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::FRAME_OFFSET) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::SHADOW) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::COLOR_FILTER) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::ENV_FOREGROUND_COLOR) != dirtySlots.end());
    ASSERT_TRUE(dirtySlots.find(RSDrawableSlot::MATERIAL_SHADER) != dirtySlots.end());
}

/**
 * @tc.name: RSDrawableHelperGetStructSize
 * @tc.desc: RSDrawableHelper<U>::GetStructSize reports the concrete helper object size.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSDrawableTest, RSDrawableHelperGetStructSize, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDrawableHelper>();
    ASSERT_NE(drawable, nullptr);

    // The subclass adds no data members, so its size matches the RSDrawableHelper<int> body the override measures.
    EXPECT_EQ(drawable->GetStructSize(), sizeof(TestDrawableHelper));
    EXPECT_EQ(drawable->GetStructSize(), sizeof(RSDrawableHelper<int>));
    EXPECT_GE(drawable->GetMemorySize(), drawable->GetStructSize());
}

/**
 * @tc.name: RSDrawableGetStructSizeDefault
 * @tc.desc: Base RSDrawable default GetStructSize reports sizeof(RSDrawable) and GetMemorySize equals it.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSDrawableTest, RSDrawableGetStructSizeDefault, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDefaultSizeDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_EQ(drawable->GetStructSize(), sizeof(RSDrawable));
    // The base implementation owns no extra CPU heap, so total memory equals the object size.
    EXPECT_EQ(drawable->GetMemorySize(), drawable->GetStructSize());
}

/**
 * @tc.name: ResetPixelStretchSlotHandlesPresence
 * @tc.desc: ResetPixelStretchSlot is a no-op without coverage drawable and marks fused skip when present.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, ResetPixelStretchSlotHandlesPresence, TestSize.Level1)
{
    RSRenderNode node(1);
    RSDrawable::Vec drawableVec;
    RSDrawable::ResetPixelStretchSlot(node, drawableVec);
    EXPECT_EQ(findMapValueRef(drawableVec, static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)), nullptr);

    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;
    RSDrawable::ResetPixelStretchSlot(node, drawableVec);
    EXPECT_TRUE(coverageDrawable->IsFusedSkip());
    coverageDrawable->OnSync();
    EXPECT_TRUE(coverageDrawable->skipDraw_);
}

/**
 * @tc.name: CanFusePixelStretchSlotChecks
 * @tc.desc: CanFusePixelStretch requires both filter slots and blocks non-safe slots in between.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, CanFusePixelStretchSlotChecks, TestSize.Level1)
{
    RSDrawable::Vec drawableVec;
    EXPECT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));

    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    EXPECT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));

    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    EXPECT_TRUE(RSDrawable::CanFusePixelStretch(drawableVec));

    // Safe intermediate slot still allows fusion.
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BG_RESTORE_BOUNDS)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    EXPECT_TRUE(RSDrawable::CanFusePixelStretch(drawableVec));

    // Non-safe intermediate slot between BACKGROUND_FILTER and COVERAGE_FILTER blocks fusion.
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    EXPECT_FALSE(RSDrawable::CanFusePixelStretch(drawableVec));
}

/**
 * @tc.name: FuzeDrawableSlotsFusionPaths
 * @tc.desc: FuzeDrawableSlots skips missing slots, blocks non-safe intermediates, and fuses negative stretch only.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsFusionPaths, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    ASSERT_NE(properties.GetBackgroundFilter(), nullptr);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);

    RSDrawable::Vec drawableVec;
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(coverageDrawable->OnUpdate(node));
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    const bool fuzedEnabled = RSSystemProperties::GetMESABlurFuzedEnabled();
    drawableVec.erase(static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE));
    EXPECT_EQ(RSDrawable::FuzeDrawableSlots(node, drawableVec), fuzedEnabled);
    EXPECT_EQ(coverageDrawable->IsFusedSkip(), fuzedEnabled);
    coverageDrawable->OnSync();
    EXPECT_EQ(coverageDrawable->skipDraw_, fuzedEnabled);

    // Positive stretch cannot fuse, so FuzeDrawableSlots returns false and clears fused skip.
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.GetEffectProperties().GenerateCoverageFilter();
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    coverageDrawable->OnSync();
    EXPECT_FALSE(coverageDrawable->skipDraw_);
}

/**
 * @tc.name: FuzeDrawableSlotsSkipsChainedCoverageFilter
 * @tc.desc: FuzeDrawableSlots does not fuse or skip a negative stretch that has a chained successor effect.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsSkipsChainedCoverageFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    ASSERT_NE(properties.GetBackgroundFilter(), nullptr);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    auto edgeLight = RSNGRenderFilterBase::Create(RSNGEffectType::EDGE_LIGHT);
    ASSERT_NE(psFilter, nullptr);
    ASSERT_NE(edgeLight, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    psFilter->nextEffect_ = edgeLight;
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);

    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(coverageDrawable->OnUpdate(node));

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;

    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    coverageDrawable->OnSync();
    EXPECT_FALSE(coverageDrawable->skipDraw_);
}

/**
 * @tc.name: FuzeDrawableSlotsSkipsBackgroundNGFilterChain
 * @tc.desc: FuzeDrawableSlots does not fuse when the MESA background filter carries a chained NG filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsSkipsBackgroundNGFilterChain, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    auto bgDrawingFilter = std::static_pointer_cast<RSDrawingFilter>(properties.GetBackgroundFilter());
    ASSERT_NE(bgDrawingFilter, nullptr);
    auto bgNGFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(bgNGFilter, nullptr);
    bgDrawingFilter->SetNGRenderFilter(bgNGFilter);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(coverageDrawable->OnUpdate(node));

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;

    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::RSFilterSetPixelStretch(
        properties, properties.GetBackgroundFilter()));
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    auto mesaFilter = std::static_pointer_cast<RSMESABlurShaderFilter>(
        bgDrawingFilter->GetShaderFilterWithType(RSUIFilterType::MESA));
    ASSERT_NE(mesaFilter, nullptr);
    EXPECT_EQ(mesaFilter->GetPixelStretchParams(), nullptr);
}

/**
 * @tc.name: FuzeDrawableSlotsUnfusesWhenUnsafeSlotInserted
 * @tc.desc: FuzeDrawableSlots clears MESA stretch and restores coverage draw when an unsafe slot is inserted.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsUnfusesWhenUnsafeSlotInserted, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    auto bgDrawingFilter = std::static_pointer_cast<RSDrawingFilter>(properties.GetBackgroundFilter());
    ASSERT_NE(bgDrawingFilter, nullptr);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(coverageDrawable->OnUpdate(node));

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;

    const bool fuzedEnabled = RSSystemProperties::GetMESABlurFuzedEnabled();
    EXPECT_EQ(RSDrawable::FuzeDrawableSlots(node, drawableVec), fuzedEnabled);
    EXPECT_EQ(coverageDrawable->IsFusedSkip(), fuzedEnabled);
    coverageDrawable->OnSync();
    EXPECT_EQ(coverageDrawable->skipDraw_, fuzedEnabled);

    // Insert an unsafe intermediate slot without manually updating coverageDrawable.
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_STYLE)] =
        std::make_shared<DrawableV2::RSSaveDrawable>(std::make_shared<uint32_t>(0));
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    coverageDrawable->OnSync();
    EXPECT_FALSE(coverageDrawable->skipDraw_);
    auto mesaFilter = std::static_pointer_cast<RSMESABlurShaderFilter>(
        bgDrawingFilter->GetShaderFilterWithType(RSUIFilterType::MESA));
    ASSERT_NE(mesaFilter, nullptr);
    EXPECT_EQ(mesaFilter->GetPixelStretchParams(), nullptr);
}

/**
 * @tc.name: FuzeDrawableSlotsTargetFilterGuards
 * @tc.desc: FuzeDrawableSlots returns false for missing bgFilter, missing MESA, null coverage, and non-stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsTargetFilterGuards, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    auto bgDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    auto coverageDrawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(coverageDrawable->OnUpdate(node));

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;

    // Missing background filter -> false.
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    // Non-drawing background filter -> false without invalid downcast in FuzeDrawableSlots / RemovePixelStretch.
    class NonDrawingTestFilter final : public RSFilter {};
    auto nonDrawingBg = std::make_shared<NonDrawingTestFilter>();
    properties.GetEffectProperties().SetBackgroundFilter(nonDrawingBg);
    bgDrawable->stagingFilter_ = nonDrawingBg;
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    // Background drawing filter without MESA -> false.
    auto nonMesaBg = std::make_shared<RSDrawingFilter>();
    properties.GetEffectProperties().SetBackgroundFilter(nonMesaBg);
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));

    // Restore valid MESA background filter; verify fusion succeeds, then guard null and non-stretch coverage filters.
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundFuzedBlurFilter();
    ASSERT_TRUE(bgDrawable->OnUpdate(node));
    const bool fuzedEnabled = RSSystemProperties::GetMESABlurFuzedEnabled();
    EXPECT_EQ(RSDrawable::FuzeDrawableSlots(node, drawableVec), fuzedEnabled);
    EXPECT_EQ(coverageDrawable->IsFusedSkip(), fuzedEnabled);
    auto bgDrawingFilter = std::static_pointer_cast<RSDrawingFilter>(properties.GetBackgroundFilter());
    ASSERT_NE(bgDrawingFilter, nullptr);
    auto mesaFilter = std::static_pointer_cast<RSMESABlurShaderFilter>(
        bgDrawingFilter->GetShaderFilterWithType(RSUIFilterType::MESA));
    ASSERT_NE(mesaFilter, nullptr);
    if (fuzedEnabled) {
        EXPECT_NE(mesaFilter->GetPixelStretchParams(), nullptr);
    }

    // Switching coverage filter to a non-stretch NG filter unfuses MESA and restores coverage draw.
    properties.SetCoverageNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    properties.GetEffectProperties().GenerateCoverageFilter();
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    EXPECT_EQ(mesaFilter->GetPixelStretchParams(), nullptr);

    // Null coverage NG filter -> false.
    properties.SetCoverageNGFilter(nullptr);
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
}

/**
 * @tc.name: FuzeDrawableSlotsSkipsEffectRenderNode
 * @tc.desc: FuzeDrawableSlots returns false when node is RSEffectRenderNode
 * @tc.type: FUNC
 */
HWTEST_F(RSDrawableTest, FuzeDrawableSlotsSkipsEffectRenderNode, TestSize.Level1)
{
    const bool fuzedEnabled = RSSystemProperties::GetMESABlurFuzedEnabled();

    // Positive control: the same fusable config on an ordinary RSRenderNode must fuse
    // (when the switch is on), otherwise the effect-node early-exit cannot be distinguished
    // from a non-fusable config.
    RSRenderNode ordinaryNode(2);
    PrepareFusableEffectConfig(ordinaryNode);
    RSDrawable::Vec ordinaryVec;
    ordinaryVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        DrawableV2::RSBackgroundFilterDrawable::OnGenerate(ordinaryNode);
    ordinaryVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] =
        DrawableV2::RSCoverageFilterDrawable::OnGenerate(ordinaryNode);
    EXPECT_EQ(RSDrawable::FuzeDrawableSlots(ordinaryNode, ordinaryVec), fuzedEnabled);

    // Build the same MESA + pixel-stretch config on an RSEffectRenderNode, so the
    // effect-node early-exit is the only reason fusion does not happen here.
    RSEffectRenderNode node(1);
    PrepareFusableEffectConfig(node);
    auto bgDrawable = std::static_pointer_cast<DrawableV2::RSBackgroundFilterDrawable>(
        DrawableV2::RSBackgroundFilterDrawable::OnGenerate(node));
    ASSERT_NE(bgDrawable, nullptr);
    auto coverageDrawable = std::static_pointer_cast<DrawableV2::RSCoverageFilterDrawable>(
        DrawableV2::RSCoverageFilterDrawable::OnGenerate(node));
    ASSERT_NE(coverageDrawable, nullptr);

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::BACKGROUND_FILTER)] = bgDrawable;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = coverageDrawable;

    // An RSEffectRenderNode must skip fusion even when the config is otherwise fusable.
    // When fuzedEnabled is true, removing the early-exit would let FuzeDrawableSlots return
    // true and break this assertion -- that is what distinguishes the new early-exit from
    // the old target-filter predicate. When fuzedEnabled is false, both paths return false
    // and the case relies on CI running with the switch enabled to differentiate them.
    EXPECT_FALSE(RSDrawable::FuzeDrawableSlots(node, drawableVec));
    EXPECT_FALSE(coverageDrawable->IsFusedSkip());
    coverageDrawable->OnSync();
    EXPECT_FALSE(coverageDrawable->skipDraw_);
}
} // namespace OHOS::Rosen
