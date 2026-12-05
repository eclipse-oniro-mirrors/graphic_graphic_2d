/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include "filter/include/filter_direction_light_para.h"
#include "filter/include/filter_unmarshalling_singleton.h"

namespace OHOS {
namespace Rosen {

using namespace testing;
using namespace testing::ext;

class DirectionLightParaTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void DirectionLightParaTest::SetUpTestCase() {}
void DirectionLightParaTest::TearDownTestCase() {}
void DirectionLightParaTest::SetUp() {}
void DirectionLightParaTest::TearDown() {}

/**
 * @tc.name: SetMaskTest
 * @tc.desc: Set mask function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, SetMaskTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    auto mask = std::make_shared<MaskPara>();
    lightPara.SetMask(mask);
    auto retMask = lightPara.GetMask();
    ASSERT_EQ(mask, retMask);
}

/**
 * @tc.name: SetMaskFactorTest
 * @tc.desc: mask factor set function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, SetMaskFactorTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    float intensity = 1.0f; // 1.0f is test data
    lightPara.SetMaskFactor(intensity);
    auto retIntensity = lightPara.GetMaskFactor();
    ASSERT_EQ(intensity, retIntensity);
}

/**
 * @tc.name: SetLightDirectionTest
 * @tc.desc: light direction setter function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, SetLightDirectionTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    Vector3f lightDirection(1.0f, 2.0f, 3.0f); // 1.0f, 2.0f, 3.0f are test data (x,y,z)
    lightPara.SetLightDirection(lightDirection);
    auto retLightDirection = lightPara.GetLightDirection();
    ASSERT_EQ(lightDirection, retLightDirection);
}

/**
 * @tc.name: SetLightColorTest
 * @tc.desc: light color setter function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, SetLightColorTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    Vector4f color(1.0f, 2.0f, 3.0f, 4.0f); // 1.0f, 2.0f, 3.0f, 4.0f are test data (r,g,b,a)
    lightPara.SetLightColor(color);
    auto retColor = lightPara.GetLightColor();
    ASSERT_EQ(color, retColor);
}

/**
 * @tc.name: SetLightIntensityTest
 * @tc.desc: light intensity setter function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, SetLightIntensityTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    float intensity = 1.0f; // 1.0f is test data
    lightPara.SetLightIntensity(intensity);
    auto retIntensity = lightPara.GetLightIntensity();
    ASSERT_EQ(intensity, retIntensity);
}

/**
 * @tc.name: CloneTest
 * @tc.desc: clone self function test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, CloneTest, TestSize.Level1)
{
    DirectionLightPara lightPara;
    DirectionLightPara lightPara2(lightPara);  // test copy constructor
    float intensity = 2.0f; // 2.0f is test data, for value-cloned test
    lightPara.SetLightIntensity(intensity);
    auto clonelightPara = std::static_pointer_cast<DirectionLightPara>(lightPara.Clone());
    EXPECT_TRUE(clonelightPara != nullptr);
    ASSERT_EQ(lightPara.GetLightIntensity(), clonelightPara->GetLightIntensity());
}

/**
 * @tc.name: MarshallingAndUnmarshallingTest
 * @tc.desc: marshalling and unmarshalling test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, MarshallingAndUnmarshallingTest, TestSize.Level1)
{
    Parcel parcel;
    DirectionLightPara lightPara;
    bool ret = lightPara.Marshalling(parcel);
    ASSERT_TRUE(ret);

    DirectionLightPara::RegisterUnmarshallingCallback();
    auto func = FilterUnmarshallingSingleton::GetInstance().GetCallback(FilterPara::ParaType::DIRECTION_LIGHT);
    ASSERT_TRUE(func != nullptr);
    
    std::shared_ptr<FilterPara> val;
    uint16_t type = 0;
    ASSERT_TRUE(parcel.ReadUint16(type));
    EXPECT_EQ(type, static_cast<uint16_t>(FilterPara::ParaType::DIRECTION_LIGHT));
    ret = func(parcel, val);
    ASSERT_TRUE(ret);

    auto lightPara2 = std::static_pointer_cast<DirectionLightPara>(val);
    ASSERT_EQ(lightPara.GetLightDirection(), lightPara2->GetLightDirection());
    ASSERT_EQ(lightPara.GetLightColor(), lightPara2->GetLightColor());
    ASSERT_EQ(lightPara.GetLightIntensity(), lightPara2->GetLightIntensity());
}

/**
 * @tc.name: MarshallingAndUnmarshallingTest002
 * @tc.desc: marshalling and unmarshalling test
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
 */
HWTEST_F(DirectionLightParaTest, MarshallingAndUnmarshallingTest002, TestSize.Level1)
{
    DirectionLightPara lightPara;
    auto mask = std::make_shared<MaskPara>();
    lightPara.SetMask(mask);
    Parcel parcel;
    auto ret = lightPara.Marshalling(parcel);
    ASSERT_FALSE(ret);

    std::shared_ptr<FilterPara> val;
    parcel.FlushBuffer();
    parcel.WriteUint16(0);
    ASSERT_FALSE(DirectionLightPara::OnUnmarshalling(parcel, val));
    parcel.WriteUint16(666);
    ASSERT_FALSE(DirectionLightPara::OnUnmarshalling(parcel, val));
    parcel.FlushBuffer();
    parcel.WriteUint16(static_cast<uint16_t>(FilterPara::ParaType::DIRECTION_LIGHT));
    ASSERT_FALSE(DirectionLightPara::OnUnmarshalling(parcel, val));
    parcel.FlushBuffer();
    parcel.WriteUint16(static_cast<uint16_t>(FilterPara::ParaType::DIRECTION_LIGHT));
    parcel.WriteBool(false);
    ASSERT_FALSE(DirectionLightPara::OnUnmarshalling(parcel, val));
}
} // namespace Rosen
} // namespace OHOS