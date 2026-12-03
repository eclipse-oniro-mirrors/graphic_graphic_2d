/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, Hardware
 * and/or software distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <gtest/gtest.h>

#include "effect/rs_render_filter_base.h"
#include "effect/rs_render_property_tag.h"
#include "feature/filter_cache_manager/rs_filter_skip_frame_controller.h"
#include "feature/filter_cache_manager/rs_filter_cache_planner.h"
#include "feature/filter_cache_manager/rs_filter_cache_manager.h"
#include "feature/filter_cache_manager/rs_filter_cache_policy.h"
#include "filter_cache_test_base.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_filter.h"
#include "render/rs_render_aibar_filter.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

// ── RSFilterCachePlannerTest ───────────────────────────────────────────────────
// Exercises the staging-phase RSFilterCachePlanner API (RecordFilterInfos, mark
// flags, skip-frame evaluation, and the new sync entry points).
class RSFilterCachePlannerTest : public FilterCacheTestBase {
public:
    static void BuildCache(std::shared_ptr<RSFilterCachePlanner> planner)
    {
        if (planner == nullptr) {
            return;
        }

        planner->storeFeedback_.lastCacheType = FilterCacheType::SNAPSHOT;
    }

    static void BuildFilteredCache(std::shared_ptr<RSFilterCachePlanner> planner)
    {
        if (planner == nullptr) {
            return;
        }

        planner->storeFeedback_.lastCacheType = FilterCacheType::FILTERED_SNAPSHOT;
    }
};

/**
 * @tc.name: IsDrawLargeAreaBlur
 * @tc.desc: test results of IsDrawLargeAreaBlur
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, IsDrawLargeAreaBlurTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    EXPECT_FALSE(planner->IsDrawLargeAreaBlur());
    planner->skipFrameController_.isLargeArea_ = true;
    planner->skipFrameController_.canSkipFrame_ = false;
    EXPECT_TRUE(planner->IsDrawLargeAreaBlur());
    planner->skipFrameController_.canSkipFrame_ = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->cacheContext_.filterBelowDirty = true;
    EXPECT_TRUE(planner->IsDrawLargeAreaBlur());
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_FALSE(planner->IsDrawLargeAreaBlur());
}

/**
 * @tc.name: IsDrawLargeAreaBlurPrecisely
 * @tc.desc: test results of IsDrawLargeAreaBlurPrecisely
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, IsDrawLargeAreaBlurPrecisely, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    EXPECT_FALSE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->skipFrameController_.isLargeArea_ = true; // default value is false
    EXPECT_TRUE(planner->IsDrawLargeAreaBlurPrecisely());

    planner->stagingParams_.forceClearCache = true; // default value is false
    EXPECT_TRUE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->stagingParams_.forceClearCache = false;

    EXPECT_TRUE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->cacheContext_.filterHashChanged = true; // default value is false
    planner->IsDrawLargeAreaBlurPrecisely();
    planner->skipFrameController_.canSkipFrame_ = true; // default value is false
    planner->IsDrawLargeAreaBlurPrecisely();

    planner->cacheContext_.filterHashChanged = false; // reset value
    EXPECT_FALSE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->cacheContext_.filterRegionChanged = true; // default value is false
    planner->IsDrawLargeAreaBlurPrecisely();
    planner->cacheContext_.filterHashChanged = true;
    planner->IsDrawLargeAreaBlurPrecisely();
    planner->cacheContext_.filterBelowDirty = true; // default value is false
    planner->IsDrawLargeAreaBlurPrecisely();

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_TRUE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->IsDrawLargeAreaBlurPrecisely();

    planner->storeFeedback_.lastCacheType = FilterCacheType::FILTERED_SNAPSHOT;
    EXPECT_TRUE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->cacheContext_.filterHashChanged = false;
    EXPECT_FALSE(planner->IsDrawLargeAreaBlurPrecisely());
    planner->storeFeedback_.lastCacheType = FilterCacheType::SNAPSHOT;
    EXPECT_FALSE(planner->IsDrawLargeAreaBlurPrecisely());
}

/**
 * @tc.name: IsForceUseFilterCache
 * @tc.desc: test results of IsForceUseFilterCache
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, IsForceUseFilterCacheTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    planner->MarkFilterForceUseCache(true);
    EXPECT_TRUE(planner->IsForceUseFilterCache());
    planner->MarkFilterForceUseCache(false);
    EXPECT_FALSE(planner->IsForceUseFilterCache());

    planner->MarkFilterForceClearCache();
    EXPECT_TRUE(planner->IsForceClearFilterCache());
    planner->stagingParams_.forceClearCache = false;
    EXPECT_FALSE(planner->IsForceClearFilterCache());

    planner->cacheContext_.filterRegionChanged = false;
    planner->MarkFilterRegionChanged();
    EXPECT_TRUE(planner->cacheContext_.filterRegionChanged);

    planner->cacheContext_.filterBelowDirty = false;
    planner->MarkFilterBelowDirty();
    EXPECT_TRUE(planner->cacheContext_.filterBelowDirty);

    planner->cacheContext_.forceClearCacheForLastFrame = false;
    planner->MarkForceClearCacheWithLastFrame();
    EXPECT_TRUE(planner->cacheContext_.forceClearCacheForLastFrame);

    planner->skipFrameController_.isLargeArea_ = false;
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    EXPECT_TRUE(planner->skipFrameController_.isLargeArea_);

    planner->cacheContext_.isEffectNode = false;
    planner->MarkEffectNode();
    EXPECT_TRUE(planner->cacheContext_.isEffectNode);

    planner->cacheContext_.filterBelowDirty = false;
    planner->skipFrameController_.pendingPurge_ = true;
    EXPECT_TRUE(planner->IsPendingPurge());
    planner->cacheContext_.filterBelowDirty = true;
    planner->skipFrameController_.pendingPurge_ = false;
    EXPECT_FALSE(planner->IsPendingPurge());
    planner->cacheContext_.filterBelowDirty = true;
    planner->skipFrameController_.pendingPurge_ = true;
    EXPECT_FALSE(planner->IsPendingPurge());

    planner->cacheContext_.filterBelowDirty = true;
    planner->stagingParams_.rotationChanged = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    EXPECT_TRUE(planner->IsSkippingFrame());
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_FALSE(planner->IsSkippingFrame());
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->cacheContext_.filterBelowDirty = false;
    planner->stagingParams_.rotationChanged = false;
    EXPECT_FALSE(planner->IsSkippingFrame());
}

/**
 * @tc.name: MarkRotationChanged
 * @tc.desc: test results of MarkRotationChanged
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, MarkRotationChangedTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    planner->stagingParams_.rotationChanged = false;
    planner->MarkRotationChanged();
    EXPECT_TRUE(planner->stagingParams_.rotationChanged);

    planner->stagingParams_.isFilterCacheValid = true;
    EXPECT_TRUE(planner->IsFilterCacheValid());
    planner->stagingParams_.isFilterCacheValid = false;
    EXPECT_FALSE(planner->IsFilterCacheValid());
}

/**
 * @tc.name: RecordFilterInfosDrivesSkipFrameViaPolicy
 * @tc.desc: ResolveCacheState evaluates the policy after the region marks, while
 *           the NG filter answers its own skip-frame capability; the controller
 *           combines both (filter->CanSkipFrame() && policyDecision.canSkip).
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, RecordFilterInfosDrivesSkipFrameViaPolicy, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    auto ngFilter = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    ASSERT_NE(ngFilter, nullptr);
    auto frostedGlass = std::static_pointer_cast<RSNGRenderFrostedGlassFilter>(ngFilter);
    ASSERT_NE(frostedGlass, nullptr);
    frostedGlass->Setter<FrostedGlassSkipFrameEnableRenderTag>(true);
    frostedGlass->Setter<FrostedGlassBlurParamsRenderTag>(Vector2f(30.0f, 0.0f));

    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    ASSERT_NE(filter, nullptr);
    filter->SetNGRenderFilter(ngFilter);
    filter->hash_ = NUM_10;

    // The region is marked before ResolveCacheState evaluates the policy.
    planner->skipFrameController_.isLargeArea_ = true;
    planner->RecordFilterInfos(filter);
    planner->ResolveCacheState();
    EXPECT_TRUE(planner->skipFrameController_.canSkipFrame_);
    EXPECT_TRUE(planner->skipFrameController_.CanSkipFrame());

    // A light radius (<= SKIP_FRAME_BLUR_THRESHOLD) makes the filter itself
    // report CanSkipFrame()=false, so the controller disables skipping.
    frostedGlass->Setter<FrostedGlassBlurParamsRenderTag>(Vector2f(10.0f, 0.0f));
    planner->RecordFilterInfos(filter);
    planner->ResolveCacheState();
    EXPECT_FALSE(planner->skipFrameController_.canSkipFrame_);
    EXPECT_FALSE(planner->skipFrameController_.CanSkipFrame());

    // Filter identity persists across ResetStagingFlags: on a frame where the
    // filter slot is not dirty, the policy is still evaluated against the last
    // recorded filter and the current region verdict.
    frostedGlass->Setter<FrostedGlassBlurParamsRenderTag>(Vector2f(30.0f, 0.0f));
    planner->ResetStagingFlags();
    planner->skipFrameController_.isLargeArea_ = true;
    planner->ResolveCacheState();
    EXPECT_TRUE(planner->skipFrameController_.canSkipFrame_);
    EXPECT_TRUE(planner->skipFrameController_.CanSkipFrame());

    // The region shrinking between evaluations stops skipping immediately.
    planner->skipFrameController_.isLargeArea_ = false;
    planner->ResolveCacheState();
    EXPECT_FALSE(planner->skipFrameController_.canSkipFrame_);
    EXPECT_FALSE(planner->skipFrameController_.CanSkipFrame());

    // Disabling the client switch also disables skipping regardless of radius.
    frostedGlass->Setter<FrostedGlassBlurParamsRenderTag>(Vector2f(30.0f, 0.0f));
    frostedGlass->Setter<FrostedGlassSkipFrameEnableRenderTag>(false);
    planner->RecordFilterInfos(filter);
    planner->ResolveCacheState();
    EXPECT_FALSE(planner->skipFrameController_.canSkipFrame_);
}

/**
 * @tc.name: RecordFilterInfosResolvesCachePolicyTest
 * @tc.desc: RecordFilterInfos passes the declared cache policy through:
 *           an undeclared policy always resolves to DEFAULT (no more
 *           blur-family fallback from FilterType alone), a declared
 *           AIBAR makes it an AIBar filter, and any explicit declaration
 *           is forwarded verbatim.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, RecordFilterInfosResolvesCachePolicyTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    ASSERT_NE(filter, nullptr);

    // Undeclared policy resolves to DEFAULT even for a blur-family FilterType;
    // the type-based fallback has been removed.
    filter->SetFilterType(RSFilter::BLUR);
    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->GetFilterType(), RSFilter::BLUR);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::DEFAULT);
    EXPECT_FALSE(planner->IsAIBarFilter());

    // An undeclared AIBAR FilterType also resolves to DEFAULT.
    filter->SetFilterType(RSFilter::AIBAR);
    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->GetFilterType(), RSFilter::AIBAR);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::DEFAULT);
    EXPECT_FALSE(planner->IsAIBarFilter());

    // An explicit AIBAR declaration makes the filter an AIBar filter.
    filter->SetCachePolicy(FilterCachePolicyType::AIBAR);
    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::AIBAR);
    EXPECT_TRUE(planner->IsAIBarFilter());

    // Any explicit declaration is forwarded verbatim.
    filter->SetFilterType(RSFilter::BLUR);
    filter->SetCachePolicy(FilterCachePolicyType::DEFAULT);
    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::DEFAULT);
    EXPECT_FALSE(planner->IsAIBarFilter());
}

/**
 * @tc.name: RecordFilterInfosPicksUpNGCachePolicyOnAttach
 * @tc.desc: Attaching an NG blur-family filter copies its trait-declared
 *           LARGE_AREA policy into the wrapper, and RecordFilterInfos
 *           forwards it to the cache frameContext.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, RecordFilterInfosPicksUpNGCachePolicyOnAttach, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    auto ngBlur = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(ngBlur, nullptr);
    EXPECT_EQ(ngBlur->GetCachePolicy(), FilterCachePolicyType::LARGE_AREA);

    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    ASSERT_NE(filter, nullptr);
    // Before attach the wrapper policy is still unset (exposed as DEFAULT resolution).
    filter->SetNGRenderFilter(ngBlur);
    EXPECT_EQ(filter->GetCachePolicy(), FilterCachePolicyType::LARGE_AREA);

    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::LARGE_AREA);
}

/**
 * @tc.name: RecordFilterInfosNGAttachOverridesDefaultPolicy
 * @tc.desc: DEFAULT is the neutral "nothing declared" value, so attaching an NG
 *           blur-family filter lets it announce LARGE_AREA; an explicit
 *           non-DEFAULT declaration still wins over the NG policy.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, RecordFilterInfosNGAttachOverridesDefaultPolicy, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    auto ngBlur = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(ngBlur, nullptr);

    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    ASSERT_NE(filter, nullptr);
    // DEFAULT means nothing was declared, so the NG policy is adopted.
    filter->SetCachePolicy(FilterCachePolicyType::DEFAULT);
    filter->SetNGRenderFilter(ngBlur);
    EXPECT_EQ(filter->GetCachePolicy(), FilterCachePolicyType::LARGE_AREA);

    planner->RecordFilterInfos(filter);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::LARGE_AREA);

    // An explicit non-DEFAULT declaration made before attach is kept.
    auto explicitFilter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    ASSERT_NE(explicitFilter, nullptr);
    explicitFilter->SetCachePolicy(FilterCachePolicyType::AIBAR);
    explicitFilter->SetNGRenderFilter(ngBlur);
    EXPECT_EQ(explicitFilter->GetCachePolicy(), FilterCachePolicyType::AIBAR);
}

/**
 * @tc.name: RecordFilterInfos
 * @tc.desc: test results of RecordFilterInfos
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, RecordFilterInfosTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    std::shared_ptr<RSDrawingFilter> rsFilter = nullptr;
    planner->RecordFilterInfos(rsFilter);
    std::shared_ptr<RSRenderFilterParaBase> shaderFilter = std::make_shared<RSRenderFilterParaBase>();
    EXPECT_NE(shaderFilter, nullptr);
    planner->cachedFilterHash_ = 1;
    rsFilter = std::make_shared<RSDrawingFilter>(shaderFilter);
    planner->RecordFilterInfos(rsFilter);
    EXPECT_EQ(planner->cachedFilterHash_, rsFilter->Hash());

    // RSFilterCachePlanner no longer drives ClearFilterCache (that's on RSFilterCacheManager);
    // exercise UpdateFlags directly to keep coverage of the staging flag bookkeeping.
    planner->skipFrameController_.pendingPurge_ = true;
    planner->UpdateFlags(FilterClearType::NONE, false);
    EXPECT_FALSE(planner->skipFrameController_.pendingPurge_);
    planner->cacheContext_.filterBelowDirty = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 3);
    planner->UpdateFlags(FilterClearType::NONE, true);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 2);
    planner->cacheContext_.filterBelowDirty = false;
    planner->stagingParams_.rotationChanged = true;
    planner->UpdateFlags(FilterClearType::NONE, true);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    planner->stagingParams_.rotationChanged = false;
    planner->filterType_ = RSFilter::AIBAR;
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    planner->UpdateFlags(FilterClearType::NONE, true);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    planner->skipFrameController_.isAIBarInteractWithHWC_ = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    planner->UpdateFlags(FilterClearType::NONE, true);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 0);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 3);
    planner->skipFrameController_.isAIBarInteractWithHWC_ = true;
    planner->UpdateFlags(FilterClearType::NONE, true);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 2);
}

/**
 * @tc.name: ReduceCacheUpdateIntervalIfPendingPurgeTest
 * @tc.desc: test results of ReduceCacheUpdateIntervalIfPendingPurge
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ReduceCacheUpdateIntervalIfPendingPurgeTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_FALSE(planner->skipFrameController_.ReduceCacheUpdateInterval(true));

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    // pendingPurge_ defaults to false: the interval is left untouched, but the call
    // still reports true because false only means the budget is exhausted.
    EXPECT_TRUE(planner->skipFrameController_.ReduceCacheUpdateInterval(true));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    planner->skipFrameController_.pendingPurge_ = true;
    EXPECT_TRUE(planner->skipFrameController_.ReduceCacheUpdateInterval(true));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 0);
}

/**
 * @tc.name: MarkAIBarCacheStatus
 * @tc.desc: test results of MarkAIBarCacheStatus
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, MarkAIBarCacheStatusTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    EXPECT_FALSE(planner->MarkAIBarCacheStatus(false));
    // AIBar is identified by the declared cache policy, not by filterType.
    planner->filterType_ = RSFilter::AIBAR;
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    EXPECT_FALSE(planner->MarkAIBarCacheStatus(false));
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->cacheContext_.forceClearCacheForLastFrame = true;
    EXPECT_FALSE(planner->MarkAIBarCacheStatus(false));
    planner->cacheContext_.forceClearCacheForLastFrame = false;
    EXPECT_TRUE(planner->MarkAIBarCacheStatus(false));
    planner->skipFrameController_.pendingPurge_ = false;
    EXPECT_TRUE(planner->MarkAIBarCacheStatus(false));
    EXPECT_TRUE(planner->MarkAIBarCacheStatus(true));
    planner->skipFrameController_.pendingPurge_ = true;
    EXPECT_TRUE(planner->MarkAIBarCacheStatus(false));
    EXPECT_TRUE(planner->MarkAIBarCacheStatus(true));
}

/**
 * @tc.name: ResolveCacheState
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueIA5FLZ
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    planner->ResolveCacheState();
    planner->stagingParams_.isFilterCacheValid = true;
    planner->cacheContext_.forceClearCacheForLastFrame = true;
    planner->ResolveCacheState();
    EXPECT_FALSE(planner->stagingParams_.isFilterCacheValid);
    planner->cacheContext_.forceClearCacheForLastFrame = false;
    planner->storeFeedback_.lastCacheType = FilterCacheType::NONE;
    planner->ResolveCacheState();
    planner->storeFeedback_.lastCacheType = FilterCacheType::SNAPSHOT;
    planner->cacheContext_.forceUseCache = true;
    planner->ResolveCacheState();
    planner->cacheContext_.forceUseCache = false;
    planner->stagingParams_.forceClearCache = true;
    planner->ResolveCacheState();
    planner->stagingParams_.forceClearCache = false;
    planner->cacheContext_.filterRegionChanged = true;
    planner->stagingParams_.rotationChanged = false;
    planner->ResolveCacheState();
    planner->cacheContext_.filterRegionChanged = false;
    planner->cacheContext_.filterBelowDirty = false;
    planner->skipFrameController_.pendingPurge_ = true;
    planner->ResolveCacheState();
    planner->cacheContext_.filterBelowDirty = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    planner->ResolveCacheState();
    planner->cacheContext_.filterBelowDirty = false;
    planner->skipFrameController_.pendingPurge_ = false;
    planner->stagingParams_.rotationChanged = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    planner->ResolveCacheState();
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->ResolveCacheState();
}

/**
 * @tc.name: ResolveCacheStateForSkipFrameWithBelowDirty
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForSkipFrameWithBelowDirty, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->RecordFilterInfos(canSkipFrameFilter1_);
    planner->cacheContext_.filterHashChanged = false;
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);

    planner->MarkFilterBelowDirty();

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::NONE);
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 0);
}

/**
 * @tc.name: ResolveCacheStateForSkipFrameWithHashChangeAndFilteredCache
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForSkipFrameWithHashChangeAndFilteredCache, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->RecordFilterInfos(canSkipFrameFilter1_);
    planner->RecordFilterInfos(canSkipFrameFilter2_);
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::FILTERED_SNAPSHOT);
}

/**
 * @tc.name: ResolveCacheStateForSkipFrameWithPrimaryAndOffscreen
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForSkipFrameWithPrimaryAndOffscreen, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);
    planner->storeFeedback_.lastCacheType = FilterCacheType::FILTERED_SNAPSHOT;

    planner->RecordFilterInfos(canSkipFrameFilter1_);
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);
    planner->lastOffscreenNodeId_ = 1000;
    planner->MarkOffscreenAndCheckForceClearCache(INVALID_NODEID);

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: MarkOffscreenAndCheckForceClearCacheWithNoneCacheType
 * @tc.desc: test MarkOffscreenAndCheckForceClearCache when lastCacheType is NONE
 * @tc.type: FUNC
 * @tc.require: issue24382
 */
HWTEST_F(RSFilterCachePlannerTest, MarkOffscreenAndCheckForceClearCacheWithNoneCacheType, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);

    planner->storeFeedback_.lastCacheType = FilterCacheType::NONE;
    planner->lastOffscreenNodeId_ = 1000;
    planner->stagingParams_.forceClearCache = false;

    planner->MarkOffscreenAndCheckForceClearCache(INVALID_NODEID);

    EXPECT_FALSE(planner->stagingParams_.forceClearCache);
    EXPECT_EQ(planner->cacheContext_.offscreenNodeId, INVALID_NODEID);
}

/**
 * @tc.name: ResolveCacheStateForSkipFrameWithFilterRegionChange
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForSkipFrameWithFilterRegionChange, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->RecordFilterInfos(canSkipFrameFilter1_);
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 1);

    planner->MarkFilterRegionChanged();

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: ResolveCacheStateForRotationChange
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForRotationChange, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->RecordFilterInfos(canSkipFrameFilter1_);
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    planner->MarkFilterRegionIsLargeArea(5000, 5000);
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);

    planner->MarkRotationChanged();

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: ResolveCacheStateForBelowDirty
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForBelowDirty, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->RecordFilterInfos(cannotSkipFrameFilter_);
    planner->MarkFilterBelowDirty();

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: ResolveCacheStateForFilterRegionChange
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForFilterRegionChange, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);

    planner->MarkFilterRegionChanged();

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: ResolveCacheStateForHashChangeWithFilteredCache
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForHashChangeWithFilteredCache, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildFilteredCache(planner);
    planner->RecordFilterInfos(canSkipFrameFilter1_);
    planner->RecordFilterInfos(canSkipFrameFilter2_);

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::FILTERED_SNAPSHOT);
}

/**
 * @tc.name: ResolveCacheStateForHashChangeWithSnapshotCache
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateForHashChangeWithSnapshotCache, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildCache(planner);
    planner->RecordFilterInfos(canSkipFrameFilter1_);
    planner->RecordFilterInfos(canSkipFrameFilter2_);

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::FILTERED_SNAPSHOT);
}

/**
 * @tc.name: ClearFilterCacheForPendingPurgeWithoutDirty
 * @tc.desc: test results of ResolveCacheState
 * @tc.type: FUNC
 * @tc.require: issueICD8D6
 */
HWTEST_F(RSFilterCachePlannerTest, ClearFilterCacheForPendingPurgeWithoutDirty, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    EXPECT_NE(planner, nullptr);
    BuildCache(planner);
    planner->skipFrameController_.pendingPurge_ = true;

    planner->ResolveCacheState();

    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: BuildCacheContextTest
 * @tc.desc: test BuildCacheContext produces a FilterCacheContext reflecting staging flags
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, BuildCacheContextTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    planner->cacheContext_.filterHashChanged = true;
    planner->cacheContext_.forceClearCacheForLastFrame = true;
    planner->cacheContext_.isEffectNode = true;
    planner->cacheContext_.isSkipFrame = true;
    planner->cacheContext_.clearType = FilterClearType::BOTH;
    planner->cacheContext_.filterRegionChanged = true;
    planner->skipFrameController_.isLargeArea_ = true;
    planner->cacheContext_.forceUseCache = true;
    planner->filterType_ = RSFilter::AIBAR;
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    planner->skipFrameController_.canSkipFrame_ = true;
    planner->cacheContext_.offscreenNodeId = 4321;

    auto frameContext = planner->BuildCacheContext();
    EXPECT_TRUE(frameContext.filterHashChanged);
    EXPECT_TRUE(frameContext.forceClearCacheForLastFrame);
    EXPECT_TRUE(frameContext.isEffectNode);
    EXPECT_TRUE(frameContext.isSkipFrame);
    EXPECT_EQ(frameContext.clearType, FilterClearType::BOTH);
    EXPECT_TRUE(frameContext.filterRegionChanged);
    EXPECT_TRUE(frameContext.forceUseCache);
    EXPECT_EQ(planner->GetFilterType(), RSFilter::AIBAR);
    EXPECT_EQ(frameContext.cachePolicy, FilterCachePolicyType::AIBAR);
    EXPECT_EQ(frameContext.offscreenNodeId, 4321);
}

/**
 * @tc.name: ApplyStoreFeedbackTest
 * @tc.desc: test ApplyStoreFeedback latches lastCacheType and lastHpaeClearCache
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ApplyStoreFeedbackTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    StoreFeedback feedback;
    feedback.lastCacheType = FilterCacheType::FILTERED_SNAPSHOT;
    feedback.lastHpaeClearCache = true;
    planner->ApplyStoreFeedback(feedback);
    EXPECT_EQ(planner->storeFeedback_.lastCacheType, FilterCacheType::FILTERED_SNAPSHOT);
    EXPECT_TRUE(planner->storeFeedback_.lastHpaeClearCache);

    feedback.lastCacheType = FilterCacheType::NONE;
    feedback.lastHpaeClearCache = false;
    planner->ApplyStoreFeedback(feedback);
    EXPECT_EQ(planner->storeFeedback_.lastCacheType, FilterCacheType::NONE);
    EXPECT_FALSE(planner->storeFeedback_.lastHpaeClearCache);
}

/**
 * @tc.name: ResetStagingFlagsTest
 * @tc.desc: test ResetStagingFlags clears stagingParams_ accumulator
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ResetStagingFlagsTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    planner->cacheContext_.filterHashChanged = true;
    planner->cacheContext_.filterRegionChanged = true;
    planner->skipFrameController_.isLargeArea_ = true;
    planner->cacheContext_.forceUseCache = true;
    planner->stagingParams_.forceClearCache = true;
    planner->cacheContext_.clearType = FilterClearType::BOTH;
    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    planner->filter_ = filter;
    planner->filterType_ = RSFilter::AIBAR;
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;

    planner->ResetStagingFlags();

    EXPECT_FALSE(planner->cacheContext_.filterHashChanged);
    EXPECT_FALSE(planner->cacheContext_.filterRegionChanged);
    EXPECT_FALSE(planner->skipFrameController_.isLargeArea_);
    EXPECT_FALSE(planner->cacheContext_.forceUseCache);
    EXPECT_FALSE(planner->stagingParams_.forceClearCache);
    // Filter identity survives the reset so the next frame can still evaluate
    // the skip-frame policy without re-recording the filter.
    EXPECT_EQ(planner->filter_, filter);
    EXPECT_EQ(planner->filterType_, RSFilter::AIBAR);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::AIBAR);
    // ResetStagingFlags re-initializes cacheContext_ and then promotes its
    // clearType to the conservative default BOTH (not NONE).
    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: GetFilterTypeAndIsLastHpaeClearCacheTest
 * @tc.desc: test GetFilterType / IsLastHpaeClearCache accessors
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, GetFilterTypeAndIsLastHpaeClearCacheTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    EXPECT_EQ(planner->GetFilterType(), RSFilter::NONE);
    EXPECT_FALSE(planner->IsLastHpaeClearCache());

    planner->filterType_ = RSFilter::AIBAR;
    planner->storeFeedback_.lastHpaeClearCache = true;
    EXPECT_EQ(planner->GetFilterType(), RSFilter::AIBAR);
    EXPECT_TRUE(planner->IsLastHpaeClearCache());
}

/**
 * @tc.name: ReduceCacheUpdateIntervalTest
 * @tc.desc: test results of ReduceCacheUpdateInterval
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ReduceCacheUpdateIntervalTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_FALSE(planner->skipFrameController_.ReduceCacheUpdateInterval());

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 2);
    EXPECT_TRUE(planner->skipFrameController_.ReduceCacheUpdateInterval());
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    EXPECT_TRUE(planner->skipFrameController_.ReduceCacheUpdateInterval());
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 0);
    EXPECT_FALSE(planner->skipFrameController_.ReduceCacheUpdateInterval());
}

// ── Sync flow test (replaces SwapDataAndInitStagingFlags) ─────────────────────
// Verifies the full staging -> render -> staging round-trip:
//   BuildCacheContext -> ApplyCacheContext -> BuildStoreFeedback -> ApplyStoreFeedback -> ResetStagingFlags
HWTEST_F(RSFilterCachePlannerTest, SyncFlowTest, TestSize.Level1)
{
    auto planner = std::make_unique<RSFilterCachePlanner>();
    auto manager = std::make_unique<RSFilterCacheManager>();
    ASSERT_NE(planner, nullptr);
    ASSERT_NE(manager, nullptr);

    // Staging accumulates flags during the process phase.
    planner->cacheContext_.filterHashChanged = true;
    planner->cacheContext_.forceClearCacheForLastFrame = true;
    planner->cacheContext_.isEffectNode = true;
    planner->cacheContext_.isSkipFrame = true;
    planner->cacheContext_.clearType = FilterClearType::BOTH;
    planner->cacheContext_.filterRegionChanged = true;
    planner->skipFrameController_.isLargeArea_ = true;
    planner->cacheContext_.forceUseCache = true;
    planner->filterType_ = RSFilter::AIBAR;
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    planner->skipFrameController_.canSkipFrame_ = true;
    planner->cacheContext_.offscreenNodeId = 9999;

    // 1. Planner produces the FilterCacheContext for sync time.
    auto frameContext = planner->BuildCacheContext();
    EXPECT_TRUE(frameContext.filterHashChanged);
    EXPECT_TRUE(frameContext.forceClearCacheForLastFrame);
    EXPECT_TRUE(frameContext.isEffectNode);
    EXPECT_TRUE(frameContext.isSkipFrame);
    EXPECT_EQ(frameContext.clearType, FilterClearType::BOTH);
    EXPECT_TRUE(frameContext.filterRegionChanged);
    EXPECT_TRUE(frameContext.forceUseCache);
    EXPECT_EQ(planner->GetFilterType(), RSFilter::AIBAR);
    EXPECT_EQ(frameContext.cachePolicy, FilterCachePolicyType::AIBAR);
    EXPECT_EQ(frameContext.offscreenNodeId, 9999);

    // 2. Store consumes the frame context (render thread).
    manager->ApplyCacheContext(frameContext);
    EXPECT_TRUE(manager->cacheContext_.filterHashChanged);
    EXPECT_TRUE(manager->cacheContext_.forceClearCacheForLastFrame);
    EXPECT_TRUE(manager->cacheContext_.isEffectNode);
    EXPECT_TRUE(manager->cacheContext_.isSkipFrame);
    EXPECT_EQ(manager->cacheContext_.clearType, FilterClearType::BOTH);
    EXPECT_TRUE(manager->cacheContext_.filterRegionChanged);
    EXPECT_TRUE(manager->cacheContext_.forceUseCache);
    EXPECT_EQ(manager->cacheContext_.cachePolicy, FilterCachePolicyType::AIBAR);
    EXPECT_EQ(manager->cacheContext_.offscreenNodeId, 9999);

    // 3. Store reports feedback after rendering.
    manager->storeFeedback_.lastCacheType = FilterCacheType::FILTERED_SNAPSHOT;
    manager->storeFeedback_.lastHpaeClearCache = true;
    auto feedback = manager->BuildStoreFeedback();
    EXPECT_EQ(feedback.lastCacheType, FilterCacheType::FILTERED_SNAPSHOT);
    EXPECT_TRUE(feedback.lastHpaeClearCache);

    // 4. Planner latches the feedback (render -> staging back-propagation).
    planner->ApplyStoreFeedback(feedback);
    EXPECT_EQ(planner->storeFeedback_.lastCacheType, FilterCacheType::FILTERED_SNAPSHOT);
    EXPECT_TRUE(planner->storeFeedback_.lastHpaeClearCache);

    // 5. Planner resets staging flags for the next frame.
    planner->ResetStagingFlags();
    EXPECT_FALSE(planner->cacheContext_.filterHashChanged);
    EXPECT_FALSE(planner->cacheContext_.forceClearCacheForLastFrame);
    EXPECT_FALSE(planner->cacheContext_.isEffectNode);
    EXPECT_FALSE(planner->cacheContext_.isSkipFrame);
    // ResetStagingFlags restores cacheContext_ with the conservative clearType BOTH.
    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
    EXPECT_FALSE(planner->cacheContext_.filterRegionChanged);
    EXPECT_FALSE(planner->skipFrameController_.isLargeArea_);
    EXPECT_FALSE(planner->cacheContext_.forceUseCache);
    // Filter identity is not per-frame evidence and must survive the reset.
    EXPECT_EQ(planner->filterType_, RSFilter::AIBAR);
    EXPECT_EQ(planner->cacheContext_.cachePolicy, FilterCachePolicyType::AIBAR);

    // Latched state must survive the reset (it's cross-phase state).
    EXPECT_EQ(planner->storeFeedback_.lastCacheType, FilterCacheType::FILTERED_SNAPSHOT);
    EXPECT_TRUE(planner->storeFeedback_.lastHpaeClearCache);

    manager.reset();
    planner.reset();
}

// Verify the sync flow handles a null manager pointer gracefully (mirrors the old
// SwapDataAndInitStagingFlags test that passed a nullptr cacheManager).
HWTEST_F(RSFilterCachePlannerTest, SyncFlowWithEmptyDecisionTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    auto manager = std::make_shared<RSFilterCacheManager>();
    ASSERT_NE(planner, nullptr);
    ASSERT_NE(manager, nullptr);

    // A freshly constructed planner's cacheContext_ keeps the FilterCacheContext
    // struct default (clearType=NONE); BuildCacheContext returns it verbatim.
    // Only ResetStagingFlags() promotes it to the conservative BOTH default.
    // ApplyCacheContext triggers ClearFilterCache(), and the default policy holds the
    // snapshot after clear, so the resulting store feedback records SNAPSHOT.
    auto frameContext = planner->BuildCacheContext();
    EXPECT_FALSE(frameContext.filterHashChanged);
    EXPECT_EQ(frameContext.clearType, FilterClearType::NONE);

    manager->ApplyCacheContext(frameContext);
    EXPECT_FALSE(manager->cacheContext_.filterHashChanged);
    EXPECT_EQ(manager->cacheContext_.clearType, FilterClearType::NONE);

    auto feedback = manager->BuildStoreFeedback();
    EXPECT_EQ(feedback.lastCacheType, FilterCacheType::SNAPSHOT);
    EXPECT_FALSE(feedback.lastHpaeClearCache);

    planner->ApplyStoreFeedback(feedback);
    EXPECT_EQ(planner->storeFeedback_.lastCacheType, FilterCacheType::SNAPSHOT);
    EXPECT_FALSE(planner->storeFeedback_.lastHpaeClearCache);

    planner->ResetStagingFlags();
    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::BOTH);
}

/**
 * @tc.name: SetCurrentVsyncRefreshRateTest001
 * @tc.desc: test static SetCurrentVsyncRefreshRate and GetCurrentVsyncRefreshRate
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, SetCurrentVsyncRefreshRateTest001, TestSize.Level1)
{
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(120);
    EXPECT_EQ(RSFilterSkipFrameController::GetCurrentVsyncRefreshRate(), 120u);
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(60);
    EXPECT_EQ(RSFilterSkipFrameController::GetCurrentVsyncRefreshRate(), 60u);
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
    EXPECT_EQ(RSFilterSkipFrameController::GetCurrentVsyncRefreshRate(), 0u);
}

/**
 * @tc.name: SetNodeFilterRateTest001
 * @tc.desc: test planner SetNodeFilterApsRate/SetNodeFilterAppRate forwarding and rate precedence
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, SetNodeFilterRateTest001, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    // default rates are invalid and the resolved node filter rate is invalid
    EXPECT_EQ(planner->skipFrameController_.nodeFilterApsRate_, INVALID_FILTER_RATE);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterAppRate_, INVALID_FILTER_RATE);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterRate_, INVALID_FILTER_RATE);
    EXPECT_FALSE(planner->skipFrameController_.IsNodeRateDriven());

    // aps rate alone drives the resolved node rate
    planner->SetNodeFilterApsRate(30);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterApsRate_, 30);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterRate_, 30);
    EXPECT_TRUE(planner->skipFrameController_.IsNodeRateDriven());

    // gradient blur keeps the rate but is exempt from rate-driven scheduling
    planner->filterType_ = RSFilter::LINEAR_GRADIENT_BLUR;
    EXPECT_EQ(planner->skipFrameController_.nodeFilterRate_, 30);
    EXPECT_FALSE(planner->skipFrameController_.IsNodeRateDriven());
    planner->filterType_ = RSFilter::NONE;

    // app rate wins over aps rate when both are valid
    planner->SetNodeFilterAppRate(60);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterAppRate_, 60);
    EXPECT_EQ(planner->skipFrameController_.nodeFilterRate_, 60);
}

/**
 * @tc.name: CalApsCacheUpdateIntervalTest001
 * @tc.desc: test CalApsCacheUpdateInterval when realtime rate is lower, equal and higher than target rate
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, CalApsCacheUpdateIntervalTest001, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
    // realtime rate lower than target rate, interval should be 0
    EXPECT_EQ(planner->skipFrameController_.CalApsCacheUpdateInterval(10, 60), 0);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(60);
    // realtime rate equals target rate, interval should be 0
    EXPECT_EQ(planner->skipFrameController_.CalApsCacheUpdateInterval(10, 60), 0);
    // realtime rate is double the target rate, interval should be ceil(60/30) - 1 = 1
    EXPECT_EQ(planner->skipFrameController_.CalApsCacheUpdateInterval(10, 30), 1);
    // realtime rate is 1.5x target rate, interval should be ceil(90/60) - 1 = 1
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(90);
    EXPECT_EQ(planner->skipFrameController_.CalApsCacheUpdateInterval(10, 60), 1);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
}

/**
 * @tc.name: CalCacheUpdateIntervalByRateTest001
 * @tc.desc: test CalCacheUpdateIntervalByRate with unset/negative target rate and
 *           unknown vsync rate (shared formula source with CalApsCacheUpdateInterval)
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, CalCacheUpdateIntervalByRateTest001, TestSize.Level1)
{
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(120);
    // unset or negative target rate: no rate-based skipping, no division by zero
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(0), 0);
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(-30), 0);
    // realtime vsync rate unknown (e.g. divided render): no skipping
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(30), 0);
    // realtime rate below target rate: no skipping
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(60);
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(120), 0);
    // exact division and ceil division: 60/60 - 1 = 0, ceil(60/24) - 1 = 2
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(60), 0);
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(24), 2);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
}

/**
 * @tc.name: CalCacheUpdateIntervalByRateTest002
 * @tc.desc: test CalCacheUpdateIntervalByRate with an extreme vsync rate stays
 *           non-negative and bounded (64-bit math + clamp, no uint32 wraparound)
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, CalCacheUpdateIntervalByRateTest002, TestSize.Level1)
{
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0xFFFFFFFF);
    // ceil(0xFFFFFFFF / 30) - 1 = 143165576: huge but positive, no int32 overflow wrap.
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(30), 143165576);
    // ceil(0xFFFFFFFF / 1) - 1 exceeds INT32_MAX and is clamped.
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(1), INT32_MAX);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
}

/**
 * @tc.name: IsPendingPurgeWithNodeFilterRateTest001
 * @tc.desc: a positive node filter rate makes IsPendingPurge return false so the
 *           per-node rate never blocks the requested faster cache update
 * @tc.type: FUNC
 * @tc.require: issueI98W2Y
 */
HWTEST_F(RSFilterCachePlannerTest, IsPendingPurgeWithNodeFilterRateTest001, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    // without a node rate, a set pendingPurge_ is reported
    planner->skipFrameController_.pendingPurge_ = true;
    EXPECT_TRUE(planner->IsPendingPurge());

    // without node rate but with filterBelowDirty, IsPendingPurge is false
    planner->cacheContext_.filterBelowDirty = true;
    EXPECT_FALSE(planner->IsPendingPurge());
    planner->cacheContext_.filterBelowDirty = false;

    // a positive node rate (aps rate alone) disables pending purge reporting
    planner->SetNodeFilterApsRate(60);
    EXPECT_FALSE(planner->IsPendingPurge());
    // app rate takes precedence and also disables pending purge reporting
    planner->SetNodeFilterAppRate(30);
    EXPECT_FALSE(planner->IsPendingPurge());
}

/**
 * @tc.name: MarkAIBarForceReduceIntervalTest
 * @tc.desc: MarkAIBarForceReduceInterval only acts on an AIBAR filter; intersecting
 *           HWC damage reduces unconditionally, otherwise it needs a pending purge.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, MarkAIBarForceReduceIntervalTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    // Non-AIBAR filter: the gate returns false and the budget is untouched.
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 2);
    EXPECT_FALSE(planner->IsAIBarFilter());
    EXPECT_FALSE(planner->MarkAIBarForceReduceInterval(true));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 2);

    // Declared AIBAR policy enables the reduction path.
    planner->cacheContext_.cachePolicy = FilterCachePolicyType::AIBAR;
    EXPECT_TRUE(planner->IsAIBarFilter());

    // Intersecting HWC damage: the cache is consumed, reduce unconditionally.
    EXPECT_TRUE(planner->MarkAIBarForceReduceInterval(true));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    EXPECT_TRUE(planner->skipFrameController_.pendingPurge_);

    // No HWC damage but a purge is already pending: still reduce.
    EXPECT_TRUE(planner->MarkAIBarForceReduceInterval(false));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 0);

    // Exhausted budget: nothing left to reduce.
    EXPECT_FALSE(planner->MarkAIBarForceReduceInterval(true));

    // Positive budget but no pending purge and no HWC damage: the interval is left
    // untouched, yet the call reports true (false only means the budget is exhausted).
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 2);
    planner->skipFrameController_.pendingPurge_ = false;
    EXPECT_TRUE(planner->MarkAIBarForceReduceInterval(false));
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 2);
}

/**
 * @tc.name: NeedClearBothWithRotationChangedTest
 * @tc.desc: NeedClearBoth returns true on a rotation frame once the skip-frame
 *           budget is exhausted, and false while the budget still has frames.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, NeedClearBothWithRotationChangedTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);

    // Rotation changed + exhausted skip-frame budget -> clear both.
    planner->stagingParams_.rotationChanged = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::ROTATION, 0);
    EXPECT_TRUE(planner->NeedClearBoth());

    // Rotation changed but the budget still has remaining frames -> no clear-both.
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::ROTATION, 1);
    EXPECT_FALSE(planner->NeedClearBoth());

    // Without rotation (and no other flags) an exhausted budget alone does not clear.
    planner->stagingParams_.rotationChanged = false;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 0);
    EXPECT_FALSE(planner->NeedClearBoth());
}

/**
 * @tc.name: ResolveCacheStateWithNodeRateDrivenTest
 * @tc.desc: When the per-node target rate drives the interval, ResolveCacheState
 *           keeps the scheduled interval instead of forcing it immediate, and the
 *           valid-cache tick only removes one frame.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveCacheStateWithNodeRateDrivenTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    planner->storeFeedback_.lastCacheType = FilterCacheType::SNAPSHOT;
    planner->SetNodeFilterApsRate(60);
    ASSERT_TRUE(planner->skipFrameController_.IsNodeRateDriven());

    planner->cacheContext_.forceClearCacheForLastFrame = true;
    planner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 3);
    planner->ResolveCacheState();

    // ForceImmediateInterval is skipped under rate-driven scheduling; the
    // USE_CACHE tick removes exactly one frame.
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 2);
    EXPECT_EQ(planner->cacheContext_.clearType, FilterClearType::NONE);
    EXPECT_TRUE(planner->stagingParams_.isFilterCacheValid);

    // Control: without a node rate the same frame forces the interval immediate.
    auto controlPlanner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(controlPlanner, nullptr);
    controlPlanner->storeFeedback_.lastCacheType = FilterCacheType::SNAPSHOT;
    controlPlanner->cacheContext_.forceClearCacheForLastFrame = true;
    controlPlanner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 3);
    controlPlanner->ResolveCacheState();
    EXPECT_EQ(controlPlanner->skipFrameController_.budget_.GetRemaining(), 0);
}

/**
 * @tc.name: ResolveIntervalPlanNodeRateDrivenTest
 * @tc.desc: ResolveIntervalPlan precedence: rotation > per-node rate > filter
 *           policy; gradient blur is exempt from rate-driven scheduling. The
 *           FILTER_POLICY branch is gated by canSkipFrame_: a filter that cannot
 *           skip frames always gets interval 0, a skippable one gets the policy
 *           interval.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ResolveIntervalPlanNodeRateDrivenTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
    planner->SetNodeFilterApsRate(60);
    ASSERT_TRUE(planner->skipFrameController_.IsNodeRateDriven());

    // Rotation outranks the node rate.
    auto rotationPlan = planner->skipFrameController_.ResolveIntervalPlan(true);
    EXPECT_EQ(rotationPlan.source, CacheIntervalSource::ROTATION);
    EXPECT_EQ(rotationPlan.frames, ROTATION_CACHE_UPDATE_INTERVAL);

    // Node rate outranks the filter policy; refresh 0 < target rate -> interval 0.
    auto ratePlan = planner->skipFrameController_.ResolveIntervalPlan(false);
    EXPECT_EQ(ratePlan.source, CacheIntervalSource::NODE_RATE);
    EXPECT_EQ(ratePlan.frames, 0);

    // Gradient blur keeps the rate but is exempt: falls back to the filter policy.
    planner->filterType_ = RSFilter::LINEAR_GRADIENT_BLUR;
    // Give the policy decision a non-zero interval so the capability gate is
    // observable: a filter that cannot skip frames must not receive a non-zero
    // interval, otherwise the cache would be reused (stale) until the budget
    // runs out instead of being rebuilt every frame while the region is dirty.
    planner->skipFrameController_.skipFrameDecision_.skipInterval = 3;
    planner->skipFrameController_.canSkipFrame_ = false;
    auto policyPlan = planner->skipFrameController_.ResolveIntervalPlan(false);
    EXPECT_EQ(policyPlan.source, CacheIntervalSource::FILTER_POLICY);
    EXPECT_EQ(policyPlan.frames, 0);

    // Same policy interval, but now the filter reports CanSkipFrame()=true, so
    // the FILTER_POLICY branch forwards the policy's skip interval verbatim.
    planner->skipFrameController_.canSkipFrame_ = true;
    auto skippablePlan = planner->skipFrameController_.ResolveIntervalPlan(false);
    EXPECT_EQ(skippablePlan.source, CacheIntervalSource::FILTER_POLICY);
    EXPECT_EQ(skippablePlan.frames, 3);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
}

/**
 * @tc.name: ReduceIntervalOnCacheValidNodeRateDrivenTest
 * @tc.desc: ReduceIntervalOnCacheValid decrements the interval on a cache-valid
 *           frame when the per-node rate drives scheduling, and skips it for
 *           gradient blur (rate kept but exempt).
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ReduceIntervalOnCacheValidNodeRateDrivenTest, TestSize.Level1)
{
    auto planner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(planner, nullptr);
    planner->SetNodeFilterApsRate(60);
    ASSERT_TRUE(planner->skipFrameController_.IsNodeRateDriven());

    planner->skipFrameController_.budget_.Set(CacheIntervalSource::NODE_RATE, 2);
    planner->skipFrameController_.ReduceIntervalOnCacheValid();
    EXPECT_EQ(planner->skipFrameController_.budget_.GetRemaining(), 1);
    EXPECT_TRUE(planner->skipFrameController_.pendingPurge_);

    // Gradient blur is exempt from rate-driven scheduling: no reduction.
    auto gradientPlanner = std::make_shared<RSFilterCachePlanner>();
    ASSERT_NE(gradientPlanner, nullptr);
    gradientPlanner->SetNodeFilterApsRate(60);
    gradientPlanner->filterType_ = RSFilter::LINEAR_GRADIENT_BLUR;
    ASSERT_FALSE(gradientPlanner->skipFrameController_.IsNodeRateDriven());
    gradientPlanner->skipFrameController_.budget_.Set(CacheIntervalSource::FILTER_POLICY, 2);
    gradientPlanner->skipFrameController_.ReduceIntervalOnCacheValid();
    EXPECT_EQ(gradientPlanner->skipFrameController_.budget_.GetRemaining(), 2);
    EXPECT_FALSE(gradientPlanner->skipFrameController_.pendingPurge_);
}

/**
 * @tc.name: LargeAreaCachePolicyEvaluateSkipFrameTest
 * @tc.desc: test all branches of LargeAreaCachePolicy::EvaluateSkipFrame, including
 *           the isLargeArea short-circuit of the (!isLargeArea || isFilterRegionChanged) guard
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, LargeAreaCachePolicyEvaluateSkipFrameTest, TestSize.Level1)
{
    const auto& policy = RSFilterCachePolicyRegistry::Instance().Get(FilterCachePolicyType::LARGE_AREA);
    SkipFrameEvidence evidence;

    // Branch 1: !isLargeArea is true (default false) -> no skip, interval 0.
    auto decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_FALSE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, 0);
    EXPECT_EQ(decision.reason, "LargeArea:NoSkip");

    // Short-circuit: isLargeArea stays false while region changed is true, the
    // second operand must not be evaluated and the result stays "no skip".
    evidence.isFilterRegionChanged = true;
    decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_FALSE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, 0);
    EXPECT_EQ(decision.reason, "LargeArea:NoSkip");

    // Branch 2: isLargeArea true but region changed -> no skip, interval 0.
    evidence.isLargeArea = true;
    decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_FALSE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, 0);
    EXPECT_EQ(decision.reason, "LargeArea:NoSkip");

    // Branch 3: large area, region stable -> skip with the property interval.
    // Rotation is no longer perceived by the policy (it is handled by
    // RSFilterSkipFrameController::ResolveIntervalPlan), so the stable-region
    // path always yields the property-configured interval.
    evidence.isFilterRegionChanged = false;
    decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_TRUE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, RSSystemProperties::GetFilterCacheUpdateInterval());
    EXPECT_EQ(decision.reason, "LargeArea:Skip");
}

/**
 * @tc.name: AIBarCachePolicyEvaluateSkipFrameTest
 * @tc.desc: test AIBarCachePolicy::EvaluateSkipFrame always returns the fixed interval,
 *           regardless of isLargeArea or isFilterRegionChanged; neither the area nor the
 *           region flag influences the AIBar decision (baseline semantics: AIBar's
 *           interval is independent of the drawn area)
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, AIBarCachePolicyEvaluateSkipFrameTest, TestSize.Level1)
{
    const auto& policy = RSFilterCachePolicyRegistry::Instance().Get(FilterCachePolicyType::AIBAR);
    SkipFrameEvidence evidence;

    // isLargeArea false (default) -> still a fixed interval skip; the area is irrelevant.
    auto decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_TRUE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, AIBAR_CACHE_UPDATE_INTERVAL);
    EXPECT_EQ(decision.reason, "AIBar:Skip");

    // isLargeArea true -> identical fixed interval skip.
    evidence.isLargeArea = true;
    decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_TRUE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, AIBAR_CACHE_UPDATE_INTERVAL);
    EXPECT_EQ(decision.reason, "AIBar:Skip");

    // Region flag is also ignored by the AIBar policy.
    evidence.isFilterRegionChanged = true;
    decision = policy.EvaluateSkipFrame(evidence);
    EXPECT_TRUE(decision.canSkip);
    EXPECT_EQ(decision.skipInterval, AIBAR_CACHE_UPDATE_INTERVAL);
    EXPECT_EQ(decision.reason, "AIBar:Skip");
}

/**
 * @tc.name: ToFilterTypeCoversAllCasesTest
 * @tc.desc: test ToFilterType maps every NG effect type case to the expected filter family
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterCachePlannerTest, ToFilterTypeCoversAllCasesTest, TestSize.Level1)
{
    EXPECT_EQ(ToFilterType(RSNGEffectType::BLUR), RSFilter::BLUR);
    EXPECT_EQ(ToFilterType(RSNGEffectType::MATERIAL_BLUR), RSFilter::MATERIAL);
    EXPECT_EQ(ToFilterType(RSNGEffectType::MATERIAL), RSFilter::MATERIAL);
    EXPECT_EQ(ToFilterType(RSNGEffectType::FROSTED_GLASS), RSFilter::FROSTED_GLASS);
    EXPECT_EQ(ToFilterType(RSNGEffectType::FROSTED_GLASS_BLUR), RSFilter::FROSTED_GLASS_BLUR);
    EXPECT_EQ(ToFilterType(RSNGEffectType::AIBAR), RSFilter::AIBAR);

    // default branch: unmapped types fall back to NONE.
    EXPECT_EQ(ToFilterType(RSNGEffectType::NONE), RSFilter::NONE);
    EXPECT_EQ(ToFilterType(RSNGEffectType::GREY), RSFilter::NONE);
    EXPECT_EQ(ToFilterType(RSNGEffectType::INVALID), RSFilter::NONE);
}
} // namespace Rosen
} // namespace OHOS
