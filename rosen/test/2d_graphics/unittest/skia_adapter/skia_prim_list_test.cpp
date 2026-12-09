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

#include <cstddef>
#include "gtest/gtest.h"
#include "skia_adapter/skia_prim_list.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace Drawing {
class SkiaPrimListTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void SkiaPrimListTest::SetUpTestCase() {}
void SkiaPrimListTest::TearDownTestCase() {}
void SkiaPrimListTest::SetUp() {}
void SkiaPrimListTest::TearDown() {}

/**
 * @tc.name: CreateAndDestroy001
 * @tc.desc: Test for creating and destroying SkiaPrimList, verifying GetType returns SKIA_ADAPTER.
 * @tc.type: FUNC
 * @tc.require: AR000GGNV3
 * @tc.author:
 */
HWTEST_F(SkiaPrimListTest, CreateAndDestroy001, TestSize.Level1)
{
    auto skiaPrimList = std::make_unique<SkiaPrimList>();
    ASSERT_TRUE(skiaPrimList != nullptr);
    EXPECT_EQ(skiaPrimList->GetType(), AdapterType::SKIA_ADAPTER);
}

/**
 * @tc.name: UpdateAlphaFactorAndGetPrimCount001
 * @tc.desc: Test for UpdateAlphaFactor with different values and verifying GetPrimCount returns 0.
 * @tc.type: FUNC
 * @tc.require: AR000GGNV3
 * @tc.author:
 */
HWTEST_F(SkiaPrimListTest, UpdateAlphaFactorAndGetPrimCount001, TestSize.Level1)
{
    SkiaPrimList skiaPrimList;
    skiaPrimList.UpdateAlphaFactor(0.0f);
    EXPECT_EQ(skiaPrimList.GetPrimCount(), 0);
    skiaPrimList.UpdateAlphaFactor(0.5f);
    EXPECT_EQ(skiaPrimList.GetPrimCount(), 0);
    skiaPrimList.UpdateAlphaFactor(1.0f);
    EXPECT_EQ(skiaPrimList.GetPrimCount(), 0);
}

/**
 * @tc.name: GetPrimCountPerType001
 * @tc.desc: Test for GetPrimCountPerType returning empty from empty SkiaPrimList, and verifying after UpdateAlphaFactor.
 * @tc.type: FUNC
 * @tc.require: AR000GGNV3
 * @tc.author:
 */
HWTEST_F(SkiaPrimListTest, GetPrimCountPerType001, TestSize.Level1)
{
    SkiaPrimList skiaPrimList;
    EXPECT_TRUE(skiaPrimList.GetPrimCountPerType().empty());
    skiaPrimList.UpdateAlphaFactor(0.5f);
    auto counts = skiaPrimList.GetPrimCountPerType();
    EXPECT_TRUE(counts.empty());
    EXPECT_EQ(skiaPrimList.GetPrimCount(), 0);
}

/**
 * @tc.name: MultipleOperations001
 * @tc.desc: Test for multiple operations on SkiaPrimList, verifying all results after combined operations.
 * @tc.type: FUNC
 * @tc.require: AR000GGNV3
 * @tc.author:
 */
HWTEST_F(SkiaPrimListTest, MultipleOperations001, TestSize.Level1)
{
    SkiaPrimList skiaPrimList;
    ASSERT_EQ(skiaPrimList.GetType(), AdapterType::SKIA_ADAPTER);
    skiaPrimList.UpdateAlphaFactor(0.5f);
    size_t count = skiaPrimList.GetPrimCount();
    auto counts = skiaPrimList.GetPrimCountPerType();
    EXPECT_EQ(count, 0);
    EXPECT_TRUE(counts.empty());
}
} // namespace Drawing
} // namespace Rosen
} // namespace OHOS