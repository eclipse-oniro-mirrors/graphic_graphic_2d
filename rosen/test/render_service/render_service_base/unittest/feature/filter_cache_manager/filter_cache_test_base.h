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

#ifndef RENDER_SERVICE_BASE_UNITTEST_FEATURE_FILTER_CACHE_MANAGER_FILTER_CACHE_TEST_BASE_H
#define RENDER_SERVICE_BASE_UNITTEST_FEATURE_FILTER_CACHE_MANAGER_FILTER_CACHE_TEST_BASE_H

#include <gtest/gtest.h>

#include <memory>

#include "common/rs_occlusion_region.h"
#include "effect/rs_render_filter_base.h"
#include "feature/filter_cache_manager/rs_filter_skip_frame_controller.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_render_aibar_filter.h"

namespace OHOS {
namespace Rosen {

// Common helper fixture shared by RSFilterCacheManagerTest and RSFilterCachePlannerTest.
// Provides the same filter fixtures and drawn region used by the original tests.
class FilterCacheTestBase : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}

    void SetUp() override
    {
        Occlusion::Region region1(Occlusion::Rect(0, 0, 500, 1000));
        drawnRegion_.OrSelf(region1);
        Occlusion::Region region2(Occlusion::Rect(1000, 0, 1500, 1000));
        drawnRegion_.OrSelf(region2);
        Occlusion::Region region3(Occlusion::Rect(500, 250, 999, 750));
        drawnRegion_.OrSelf(region3);

        cannotSkipFrameFilter_ = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
        cannotSkipFrameFilter_->SetSkipFrame(false);
        cannotSkipFrameFilter_->hash_ = NUM_10;

        canSkipFrameFilter1_ = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
        canSkipFrameFilter1_->SetSkipFrame(true);
        canSkipFrameFilter1_->hash_ = NUM_20;

        canSkipFrameFilter2_ = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
        canSkipFrameFilter2_->SetSkipFrame(true);
        canSkipFrameFilter2_->hash_ = NUM_40;

        aibarFilter_ = std::make_shared<RSDrawingFilter>(std::make_shared<RSAIBarShaderFilter>());
        cannotSkipFrameFilter_->SetSkipFrame(false);
        aibarFilter_->hash_ = NUM_50;
    }

    void TearDown() override
    {
        cannotSkipFrameFilter_.reset();
        canSkipFrameFilter1_.reset();
        canSkipFrameFilter2_.reset();
        aibarFilter_.reset();
        // Tests sharing this binary set the process-wide vsync rate; reset it so a
        // failing case cannot leak its rate into the following ones.
        RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
    }

    static const uint32_t NUM_10 = 10;
    static const uint32_t NUM_20 = 20;
    static const uint32_t NUM_40 = 40;
    static const uint32_t NUM_50 = 50;
    static const uint32_t NUM_500 = 500;

    std::shared_ptr<RSDrawingFilter> cannotSkipFrameFilter_ = nullptr;
    std::shared_ptr<RSDrawingFilter> canSkipFrameFilter1_ = nullptr;
    std::shared_ptr<RSDrawingFilter> canSkipFrameFilter2_ = nullptr;
    std::shared_ptr<RSDrawingFilter> aibarFilter_ = nullptr;
    Occlusion::Region drawnRegion_;
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_UNITTEST_FEATURE_FILTER_CACHE_MANAGER_FILTER_CACHE_TEST_BASE_H
