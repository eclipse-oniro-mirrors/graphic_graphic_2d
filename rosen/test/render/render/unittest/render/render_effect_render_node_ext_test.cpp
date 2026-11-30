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
#include "render_thread/rs_render_thread_visitor.h"

#include "common/rs_obj_abs_geometry.h"
#include "drawable/rs_drawable.h"
#include "drawable/rs_property_drawable_background.h"
#include "params/rs_effect_render_params.h"
#include "pipeline/rs_effect_render_node.h"
#include "platform/common/rs_log.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr float DEFAULT_BLUR_RADIUS = 1.f;
constexpr int32_t FILTER_RECT_EDGE = 10;
constexpr int32_t UNIT_RECT_EDGE = 1;
constexpr uint64_t ATTACHED_SCREEN_ID = 7;
} // namespace

class RenderEffectRenderNodeExtTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};
    static inline Drawing::Canvas canvas;
};

void RenderEffectRenderNodeExtTest::SetUpTestCase() {}
void RenderEffectRenderNodeExtTest::TearDownTestCase() {}
void RenderEffectRenderNodeExtTest::SetUp() {}
void RenderEffectRenderNodeExtTest::TearDown() {}

HWTEST_F(RenderEffectRenderNodeExtTest, PrepareAndProcessWithNullVisitor001, TestSize.Level1)
{
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    RSEffectRenderNode rsEffectRenderNode(id, context);
    rsEffectRenderNode.Prepare(visitor);
    rsEffectRenderNode.Process(visitor);
    ASSERT_TRUE(true);
}

HWTEST_F(RenderEffectRenderNodeExtTest, PrepareAndProcessWithRenderThreadVisitor001, TestSize.Level1)
{
    std::shared_ptr<RSNodeVisitor> visitor = std::make_shared<RSRenderThreadVisitor>();
    RSEffectRenderNode rsEffectRenderNode(id, context);
    rsEffectRenderNode.Prepare(visitor);
    rsEffectRenderNode.Process(visitor);
    ASSERT_TRUE(true);
}

HWTEST_F(RenderEffectRenderNodeExtTest, QuickPrepareWithAndWithoutVisitor001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    std::shared_ptr<RSNodeVisitor> visitor = nullptr;
    rsEffectRenderNode.QuickPrepare(visitor);
    EXPECT_FALSE(rsEffectRenderNode.preStaticStatus_);

    visitor = std::make_shared<RSRenderThreadVisitor>();
    rsEffectRenderNode.QuickPrepare(visitor);
    EXPECT_FALSE(rsEffectRenderNode.preStaticStatus_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, ProcessRenderBeforeChildrenWithBlurFilter001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    Drawing::Canvas canvas(UNIT_RECT_EDGE, UNIT_RECT_EDGE);
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    rsEffectRenderNode.renderProperties_.SetHaveEffectRegion(true);

    auto backgroundFilter = RSFilter::CreateBlurFilter(DEFAULT_BLUR_RADIUS, DEFAULT_BLUR_RADIUS);
    rsEffectRenderNode.renderProperties_.GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    paintFilterCanvas.SetCacheType(RSPaintFilterCanvas::CacheType::OFFSCREEN);
    rsEffectRenderNode.ProcessRenderBeforeChildren(paintFilterCanvas);
    paintFilterCanvas.SetCacheType(RSPaintFilterCanvas::CacheType::UNDEFINED);
    rsEffectRenderNode.ProcessRenderBeforeChildren(paintFilterCanvas);
    ASSERT_TRUE(rsEffectRenderNode.renderProperties_.GetHaveEffectRegion());
}

HWTEST_F(RenderEffectRenderNodeExtTest, ProcessRenderBeforeChildrenWithBgImage001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    Drawing::Canvas canvas(UNIT_RECT_EDGE, UNIT_RECT_EDGE);
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto image = std::make_shared<RSImage>();
    rsEffectRenderNode.renderProperties_.SetBgImage(image);
    rsEffectRenderNode.ProcessRenderBeforeChildren(paintFilterCanvas);
    EXPECT_NE(rsEffectRenderNode.renderProperties_.GetBgImage(), nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetEffectRegionWithDifferentRects001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    Drawing::RectI unitRect(UNIT_RECT_EDGE, UNIT_RECT_EDGE, UNIT_RECT_EDGE, UNIT_RECT_EDGE);
    rsEffectRenderNode.SetEffectRegion(unitRect);
    rsEffectRenderNode.SetEffectRegion(std::nullopt);

    Drawing::RectI originRect(0, 0, UNIT_RECT_EDGE, UNIT_RECT_EDGE);
    rsEffectRenderNode.renderProperties_.boundsGeo_->absRect_.data_[0] = 1.f;
    rsEffectRenderNode.renderProperties_.boundsGeo_->absRect_.data_[1] = 1.f;
    rsEffectRenderNode.SetEffectRegion(originRect);
    ASSERT_FALSE(rsEffectRenderNode.GetMutableRenderProperties().GetHaveEffectRegion());
}

HWTEST_F(RenderEffectRenderNodeExtTest, GetFilterRectWithAndWithoutEffectChildren001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    Drawing::RectI effectRect(0, 0, FILTER_RECT_EDGE, FILTER_RECT_EDGE);
    rsEffectRenderNode.SetEffectRegion(effectRect);
    rsEffectRenderNode.GetFilterRect();

    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = true;
    rsEffectRenderNode.GetFilterRect();
    ASSERT_FALSE(rsEffectRenderNode.GetMutableRenderProperties().GetHaveEffectRegion());
}

HWTEST_F(RenderEffectRenderNodeExtTest, InitializeEffectRegion001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    auto effectRegion = rsEffectRenderNode.InitializeEffectRegion();
    ASSERT_TRUE(effectRegion.has_value());
    EXPECT_TRUE(effectRegion->IsEmpty());
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetVisitedFilterCacheStatusAndGet001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    ASSERT_TRUE(rsEffectRenderNode.IsVisitedFilterCacheEmpty());
    rsEffectRenderNode.SetVisitedFilterCacheStatus(false);
    ASSERT_FALSE(rsEffectRenderNode.IsVisitedFilterCacheEmpty());
    rsEffectRenderNode.SetVisitedFilterCacheStatus(true);
    ASSERT_TRUE(rsEffectRenderNode.IsVisitedFilterCacheEmpty());
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetRotationChangedAndGetRotationChanged001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    ASSERT_FALSE(rsEffectRenderNode.GetRotationChanged());
    rsEffectRenderNode.SetRotationChanged(true);
    ASSERT_TRUE(rsEffectRenderNode.GetRotationChanged());
    rsEffectRenderNode.SetRotationChanged(false);
    ASSERT_FALSE(rsEffectRenderNode.GetRotationChanged());
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetCurrentAttachedScreenIdAndGet001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    ASSERT_EQ(rsEffectRenderNode.GetCurrentAttachedScreenId(), INVALID_SCREEN_ID);
    rsEffectRenderNode.SetCurrentAttachedScreenId(ATTACHED_SCREEN_ID);
    ASSERT_EQ(rsEffectRenderNode.GetCurrentAttachedScreenId(), ATTACHED_SCREEN_ID);
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetFoldStatusChanged001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    ASSERT_FALSE(rsEffectRenderNode.foldStatusChanged_);
    rsEffectRenderNode.SetFoldStatusChanged(true);
    ASSERT_TRUE(rsEffectRenderNode.foldStatusChanged_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetEffectIntersectWithDRMAndGet001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    ASSERT_FALSE(rsEffectRenderNode.GetEffectIntersectWithDRM());
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.SetEffectIntersectWithDRM(true);
    ASSERT_TRUE(rsEffectRenderNode.GetEffectIntersectWithDRM());
    ASSERT_NE(rsEffectRenderNode.stagingRenderParams_, nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, SetDarkColorModeAndGet001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    ASSERT_FALSE(rsEffectRenderNode.GetDarkColorMode());
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.SetDarkColorMode(true);
    ASSERT_TRUE(rsEffectRenderNode.GetDarkColorMode());
    ASSERT_NE(rsEffectRenderNode.stagingRenderParams_, nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, IsStaticCachedFlag001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    ASSERT_FALSE(rsEffectRenderNode.IsStaticCached());
    rsEffectRenderNode.isStaticCached_ = true;
    ASSERT_TRUE(rsEffectRenderNode.IsStaticCached());
}

HWTEST_F(RenderEffectRenderNodeExtTest, InitRenderParamsCreatesEffectParams001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.stagingRenderParams_ = nullptr;
    rsEffectRenderNode.InitRenderParams();
    ASSERT_NE(rsEffectRenderNode.stagingRenderParams_, nullptr);
    auto effectParams = static_cast<RSEffectRenderParams*>(rsEffectRenderNode.stagingRenderParams_.get());
    ASSERT_NE(effectParams, nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkFilterHasEffectChildrenWithBlurFilter001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.MarkFilterHasEffectChildren();
    ASSERT_FALSE(rsEffectRenderNode.FirstFrameHasEffectChildren());

    auto backgroundFilter = RSFilter::CreateBlurFilter(DEFAULT_BLUR_RADIUS, DEFAULT_BLUR_RADIUS);
    rsEffectRenderNode.renderProperties_.GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.MarkFilterHasEffectChildren();
    EXPECT_NE(rsEffectRenderNode.stagingRenderParams_, nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, EffectNodeShouldPaintWithoutVisibleEffect001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = false;
    rsEffectRenderNode.SetChildHasVisibleEffect(false);
    EXPECT_FALSE(rsEffectRenderNode.EffectNodeShouldPaint());
}

HWTEST_F(RenderEffectRenderNodeExtTest, UpdateFilterCacheWithSelfDirtyWithMaterialFilter001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.UpdateFilterCacheWithSelfDirty();
    EXPECT_EQ(rsEffectRenderNode.GetFilterDrawable(false), nullptr);

    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    filterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();
    filterDrawable->stagingCacheManager_->stagingForceUseCache_ = true;
    rsEffectRenderNode.UpdateFilterCacheWithSelfDirty();
    filterDrawable->stagingCacheManager_->stagingForceUseCache_ = false;
    rsEffectRenderNode.UpdateFilterCacheWithSelfDirty();
    EXPECT_FALSE(filterDrawable->stagingCacheManager_->stagingFilterRegionChanged_ ||
                 filterDrawable->stagingCacheManager_->stagingFilterInteractWithDirty_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, UpdateFilterCacheWithSelfDirtyWithBackgroundFilter001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    auto backgroundFilterDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        backgroundFilterDrawable;
    rsEffectRenderNode.UpdateFilterCacheWithSelfDirty();
    EXPECT_FALSE(rsEffectRenderNode.backgroundFilterRegionChanged_);

    backgroundFilterDrawable->stagingVisibleRectInfo_ =
        std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    backgroundFilterDrawable->stagingVisibleRectInfo_->snapshotRect_ =
        RectI(0, 0, FILTER_RECT_EDGE, FILTER_RECT_EDGE);
    rsEffectRenderNode.UpdateFilterCacheWithSelfDirty();
    EXPECT_FALSE(rsEffectRenderNode.backgroundFilterRegionChanged_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, CheckBlurFilterCacheNeedForceClearOrSaveWithRotation001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(false, false);
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(false, true);

    auto backgroundFilter = RSFilter::CreateBlurFilter(DEFAULT_BLUR_RADIUS, DEFAULT_BLUR_RADIUS);
    rsEffectRenderNode.renderProperties_.GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(true, false);
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(true, true);
    EXPECT_EQ(rsEffectRenderNode.GetFilterDrawable(false), nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, CheckBlurFilterCacheNeedForceClearOrSaveWithFoldStatus001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    filterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();
    filterDrawable->stagingCacheManager_->stagingForceClearCache_ = false;
    filterDrawable->stagingCacheManager_->stagingForceUseCache_ = false;

    rsEffectRenderNode.foldStatusChanged_ = true;
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(false, false);
    rsEffectRenderNode.CheckBlurFilterCacheNeedForceClearOrSave(false, true);
    EXPECT_TRUE(filterDrawable->stagingCacheManager_->stagingForceClearCache_ ||
                filterDrawable->stagingCacheManager_->stagingForceUseCache_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, CheckFilterCacheNeedForceClearAndSave001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    EXPECT_FALSE(rsEffectRenderNode.CheckFilterCacheNeedForceClear());
    EXPECT_FALSE(rsEffectRenderNode.CheckFilterCacheNeedForceSave());

    auto filterDrawable = std::make_shared<DrawableV2::RSFilterDrawable>();
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COMPOSITING_FILTER)] =
        filterDrawable;
    filterDrawable->MarkFilterForceClearCache();
    EXPECT_TRUE(rsEffectRenderNode.CheckFilterCacheNeedForceClear());
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkFilterCacheFlagsWithForceClearFilterCache001, TestSize.Level1)
{
    RSEffectRenderNode node(1);
    std::shared_ptr<RSDirtyRegionManager> rsDirtyManager = std::make_shared<RSDirtyRegionManager>();
    std::shared_ptr<DrawableV2::RSFilterDrawable> filterDrawable = std::make_shared<DrawableV2::RSFilterDrawable>();
    filterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();
    filterDrawable->cacheManager_ = std::make_unique<RSFilterCacheManager>();
    filterDrawable->MarkFilterForceClearCache();

    RectI filterRect(0, 0, FILTER_RECT_EDGE, FILTER_RECT_EDGE);
    node.GetFilterRegionInfo().filterRegion_ = filterRect;
    node.GetFilterRegionInfo().defaultFilterRegion_ = filterRect;
    node.MarkFilterCacheFlags(filterDrawable, *rsDirtyManager, false);
    EXPECT_EQ(rsDirtyManager->GetCurrentFrameDirtyRegion(), filterRect);
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkFilterCacheFlagsWithRotationChanged001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    auto filterDrawable = std::make_shared<DrawableV2::RSFilterDrawable>();
    RSDirtyRegionManager dirtyManager;
    rsEffectRenderNode.isRotationChanged_ = true;
    rsEffectRenderNode.MarkFilterCacheFlags(filterDrawable, dirtyManager, true);

    filterDrawable->MarkFilterForceUseCache(true);
    rsEffectRenderNode.MarkFilterCacheFlags(filterDrawable, dirtyManager, false);
    filterDrawable->MarkFilterForceClearCache();
    rsEffectRenderNode.MarkFilterCacheFlags(filterDrawable, dirtyManager, false);
    EXPECT_TRUE(rsEffectRenderNode.isRotationChanged_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkClearFilterCacheIfEffectChildrenChanged001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.MarkClearFilterCacheIfEffectChildrenChanged();
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    filterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();
    filterDrawable->stagingCacheManager_->stagingForceUseCache_ = true;
    filterDrawable->stagingCacheManager_->stagingForceClearCache_ = true;

    rsEffectRenderNode.MarkClearFilterCacheIfEffectChildrenChanged();
    filterDrawable->stagingCacheManager_->stagingForceUseCache_ = false;
    rsEffectRenderNode.MarkClearFilterCacheIfEffectChildrenChanged();
    EXPECT_NE(filterDrawable->stagingCacheManager_, nullptr);
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkClearFilterCacheWhenVisibleEffectChanges001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    auto filterDrawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSRenderParams>(id);
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::MATERIAL_FILTER)] = filterDrawable;
    filterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();

    auto& bgProperties = rsEffectRenderNode.GetMutableRenderProperties();
    bgProperties.GetEffectProperties().GetFilterEffect().materialFilter_ = std::make_shared<RSFilter>();
    bgProperties.GetEffectProperties().SetBackgroundFilter(std::make_shared<RSFilter>());
    rsEffectRenderNode.lastFrameHasVisibleEffectWithoutEmptyRect_ = false;
    rsEffectRenderNode.SetChildHasVisibleFilter(false);
    rsEffectRenderNode.MarkClearFilterCacheIfEffectChildrenChanged();
    EXPECT_TRUE(rsEffectRenderNode.IsForceClearFilterCache(filterDrawable));
}

HWTEST_F(RenderEffectRenderNodeExtTest, OnFilterCacheStateChangedWithStagingParams001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.OnFilterCacheStateChanged();
    auto effectParams = static_cast<RSEffectRenderParams*>(rsEffectRenderNode.stagingRenderParams_.get());
    ASSERT_NE(effectParams, nullptr);
    EXPECT_FALSE(effectParams->GetCacheValid());
}

HWTEST_F(RenderEffectRenderNodeExtTest, UpdateFilterCacheWithBelowDirty001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id, context);
    RSDirtyRegionManager dirtyManager;
    rsEffectRenderNode.UpdateFilterCacheWithBelowDirty(
        Occlusion::Rect(dirtyManager.GetCurrentFrameDirtyRegion()), RSDrawableSlot::COMPOSITING_FILTER);

    rsEffectRenderNode.isRotationChanged_ = true;
    rsEffectRenderNode.preRotationStatus_ = false;
    rsEffectRenderNode.UpdateFilterCacheWithBelowDirty(
        Occlusion::Rect(dirtyManager.GetCurrentFrameDirtyRegion()), RSDrawableSlot::BACKGROUND_FILTER);
    ASSERT_TRUE(true);
}

HWTEST_F(RenderEffectRenderNodeExtTest, MarkFilterDebugEnabledWithCacheManager001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.MarkFilterDebugEnabled();
    auto backgroundFilterDrawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    rsEffectRenderNode.GetDrawableVec(__func__)[static_cast<uint32_t>(RSDrawableSlot::BACKGROUND_FILTER)] =
        backgroundFilterDrawable;
    backgroundFilterDrawable->stagingCacheManager_ = nullptr;
    rsEffectRenderNode.MarkFilterDebugEnabled();

    backgroundFilterDrawable->stagingCacheManager_ = std::make_unique<RSFilterCacheManager>();
    rsEffectRenderNode.MarkFilterDebugEnabled();
    EXPECT_TRUE(backgroundFilterDrawable->stagingCacheManager_->debugEnabled_);
}

HWTEST_F(RenderEffectRenderNodeExtTest, UpdateChildHasVisibleEffectWithoutEmptyRect001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.stagingRenderParams_ = std::make_unique<RSEffectRenderParams>(rsEffectRenderNode.GetId());
    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = true;
    rsEffectRenderNode.SetChildHasVisibleEffect(false);
    EXPECT_FALSE(rsEffectRenderNode.ChildHasVisibleEffect());

    rsEffectRenderNode.UpdateChildHasVisibleEffectWithoutEmptyRect();
    EXPECT_FALSE(rsEffectRenderNode.ChildHasVisibleEffectWithoutEmptyRect());

    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = true;
    rsEffectRenderNode.SetChildHasVisibleEffect(true);
    EXPECT_TRUE(rsEffectRenderNode.ChildHasVisibleEffect());
    rsEffectRenderNode.UpdateChildHasVisibleEffectWithoutEmptyRect();
    EXPECT_FALSE(rsEffectRenderNode.ChildHasVisibleEffectWithoutEmptyRect());
}

HWTEST_F(RenderEffectRenderNodeExtTest, UpdateChildHasVisibleEffectWithContext001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = true;
    auto context = std::make_shared<RSContext>();
    rsEffectRenderNode.context_ = context->weak_from_this();
    rsEffectRenderNode.UpdateChildHasVisibleEffectWithoutEmptyRect();
    EXPECT_FALSE(rsEffectRenderNode.ChildHasVisibleEffectWithoutEmptyRect());
}

HWTEST_F(RenderEffectRenderNodeExtTest, ResetChildRelevantFlags001, TestSize.Level1)
{
    RSEffectRenderNode rsEffectRenderNode(id);
    rsEffectRenderNode.hasEffectChildrenWithoutEmptyRect_ = true;
    rsEffectRenderNode.SetChildHasVisibleEffect(true);
    rsEffectRenderNode.ResetChildRelevantFlags();
    EXPECT_FALSE(rsEffectRenderNode.ChildHasVisibleEffect());
}
} // namespace OHOS::Rosen
