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

#include "animation/rs_value_estimator.h"
#include "modifier/rs_render_property.h"
#include "modifier_ng/geometry/rs_bounds_render_modifier.h"
#include "modifier_ng/geometry/rs_frame_render_modifier.h"
#include "modifier_ng/geometry/rs_transform_render_modifier.h"
#include "pipeline/rs_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class RSRealDirtyMarkerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRealDirtyMarkerTest::SetUpTestCase() {}
void RSRealDirtyMarkerTest::TearDownTestCase() {}
void RSRealDirtyMarkerTest::SetUp() {}
void RSRealDirtyMarkerTest::TearDown() {}

/**
 * @tc.name: InitNullProperty
 * @tc.desc: Test Init returns when property is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitNullProperty, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    // property == nullptr
    marker.Init(nullptr);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitNullModifier
 * @tc.desc: Test Init returns when property modifier is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitNullModifier, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    auto property = std::make_shared<RSRenderProperty<bool>>();
    // property's modifier is nullptr
    ASSERT_EQ(property->GetModifierNG().lock(), nullptr);
    marker.Init(property);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitInvalidModifierType
 * @tc.desc: Test Init returns when modifier type is neither BOUNDS nor FRAME
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitInvalidModifierType, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    auto node = std::make_shared<RSRenderNode>(1);
    auto property = std::make_shared<RSRenderProperty<bool>>();
    auto modifier = std::make_shared<ModifierNG::RSTransformRenderModifier>();
    property->Attach(*node, modifier);
    // modifier type is TRANSFORM
    ASSERT_EQ(modifier->GetType(), ModifierNG::RSModifierType::TRANSFORM);
    marker.Init(property);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitNullNode
 * @tc.desc: Test Init returns when bounds modifier property has no node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitNullNode, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    auto property = std::make_shared<RSRenderProperty<bool>>();
    auto boundsModifier = std::make_shared<ModifierNG::RSBoundsRenderModifier>();
    property->modifier_ = boundsModifier;
    // modifier is BOUNDS but node is nullptr
    ASSERT_TRUE(property->node_.expired());
    marker.Init(property);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitNullBoundsModifier
 * @tc.desc: Test Init returns when frame property has no bounds modifier on node
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitNullBoundsModifier, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    auto node = std::make_shared<RSRenderNode>(1);
    auto property = std::make_shared<RSRenderProperty<bool>>();
    auto frameModifier = ModifierNG::RSRenderModifier::MakeRenderModifier<bool>(
        ModifierNG::RSModifierType::FRAME, property, 1);
    ASSERT_NE(frameModifier, nullptr);
    node->AddModifier(frameModifier);
    // modifier is FRAME, node is not nullptr and bounds modifier is nullptr
    ASSERT_EQ(node->GetModifierNG(ModifierNG::RSModifierType::BOUNDS), nullptr);
    marker.Init(property);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitNullDirtyProperty
 * @tc.desc: Test Init returns when bounds modifier has no dirty property
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitNullDirtyProperty, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    auto node = std::make_shared<RSRenderNode>(1);
    auto boundsProperty = std::make_shared<RSRenderProperty<Vector4f>>(Vector4f(), 1);
    auto boundsModifier = ModifierNG::RSRenderModifier::MakeRenderModifier<Vector4f>(
        ModifierNG::RSModifierType::BOUNDS, boundsProperty, 1);
    ASSERT_NE(boundsModifier, nullptr);
    node->AddModifier(boundsModifier);
    // dirty property on bounds modifier is nullptr
    ASSERT_EQ(boundsModifier->GetProperty(ModifierNG::RSPropertyType::MARK_REAL_SIZE_DIRTY), nullptr);
    marker.Init(boundsProperty);
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: InitValidDirtyProperty
 * @tc.desc: Test Init caches the dirty property when bounds modifier has one
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, InitValidDirtyProperty, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    auto node = std::make_shared<RSRenderNode>(1);
    auto boundsProperty = std::make_shared<RSRenderProperty<Vector4f>>(Vector4f(), 1);
    auto boundsModifier = ModifierNG::RSRenderModifier::MakeRenderModifier<Vector4f>(
        ModifierNG::RSModifierType::BOUNDS, boundsProperty, 1);
    ASSERT_NE(boundsModifier, nullptr);
    node->AddModifier(boundsModifier);
    auto dirtyProperty = std::make_shared<RSRenderProperty<bool>>();
    boundsModifier->AttachProperty(ModifierNG::RSPropertyType::MARK_REAL_SIZE_DIRTY, dirtyProperty);
    // dirty property on bounds modifier is not nullptr
    marker.Init(boundsProperty);
    EXPECT_EQ(marker.property_, dirtyProperty);
}

/**
 * @tc.name: MarkRealDirtyNullProperty
 * @tc.desc: Test MarkRealDirty returns when property is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, MarkRealDirtyNullProperty, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    // property_ == nullptr
    ASSERT_EQ(marker.property_, nullptr);
    marker.MarkRealDirty();
    EXPECT_EQ(marker.property_, nullptr);
}

/**
 * @tc.name: MarkRealDirtyValidProperty
 * @tc.desc: Test MarkRealDirty sets the property to true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRealDirtyMarkerTest, MarkRealDirtyValidProperty, TestSize.Level0)
{
    RSRealDirtyMarker marker;
    marker.property_ = std::make_shared<RSRenderProperty<bool>>();
    // property_ != nullptr
    ASSERT_NE(marker.property_, nullptr);
    ASSERT_FALSE(marker.property_->Get());
    marker.MarkRealDirty();
    EXPECT_TRUE(marker.property_->Get());
}

} // namespace Rosen
} // namespace OHOS
