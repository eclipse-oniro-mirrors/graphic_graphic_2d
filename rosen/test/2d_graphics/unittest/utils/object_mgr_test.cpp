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

#include "gtest/gtest.h"

#include "text/typeface.h"
#include "utils/object_mgr.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace Drawing {
namespace {
// MakeFromFile returns a fresh instance with no cache holding it, so the map can own the last
// reference; MakeDefault is served from the system font cache and keeps use_count above one.
std::shared_ptr<Typeface> LoadTypeface()
{
    const char* const fontPaths[] = {
        "/system/fonts/Roboto-Regular.ttf",
        "/system/fonts/NotoSansCJK-Regular.ttc",
    };
    for (const char* path : fontPaths) {
        std::shared_ptr<Typeface> typeface = Typeface::MakeFromFile(path, 0);
        if (typeface != nullptr) {
            return typeface;
        }
    }
    return nullptr;
}
} // namespace

class TypefaceMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void TypefaceMgrTest::SetUpTestCase() {}
void TypefaceMgrTest::TearDownTestCase() {}
void TypefaceMgrTest::SetUp() {}
void TypefaceMgrTest::TearDown() {}

/*
 * @tc.name: TypefaceMgrTest001
 * @tc.desc: test Remove with a key that was never inserted
 * @tc.type: FUNC
 */
HWTEST_F(TypefaceMgrTest, TypefaceMgrTest001, TestSize.Level1)
{
    TypefaceMgr& instance = TypefaceMgr::GetInstance();
    int keyObj = 0;
    void* key = &keyObj;
    EXPECT_FALSE(instance.Remove(key));
    EXPECT_FALSE(instance.Remove(nullptr));
}

/*
 * @tc.name: TypefaceMgrTest002
 * @tc.desc: test Insert Find Remove round trip and repeated Remove
 * @tc.type: FUNC
 */
HWTEST_F(TypefaceMgrTest, TypefaceMgrTest002, TestSize.Level1)
{
    TypefaceMgr& instance = TypefaceMgr::GetInstance();
    std::shared_ptr<Typeface> typeface = LoadTypeface();
    ASSERT_NE(typeface, nullptr);
    int keyObj = 0;
    void* key = &keyObj;
    instance.Insert(key, typeface);
    std::shared_ptr<Typeface> found = instance.Find(key);
    EXPECT_EQ(found.get(), typeface.get());
    EXPECT_TRUE(instance.Remove(key));
    EXPECT_EQ(instance.Find(key), nullptr);
    EXPECT_FALSE(instance.Remove(key));
}

/*
 * @tc.name: TypefaceMgrTest003
 * @tc.desc: test Remove when the map holds the last reference, use_count is one when checked
 * @tc.type: FUNC
 */
HWTEST_F(TypefaceMgrTest, TypefaceMgrTest003, TestSize.Level1)
{
    TypefaceMgr& instance = TypefaceMgr::GetInstance();
    std::shared_ptr<Typeface> typeface = LoadTypeface();
    ASSERT_NE(typeface, nullptr);
    std::weak_ptr<Typeface> watcher(typeface);
    int keyObj = 0;
    void* key = &keyObj;
    instance.Insert(key, typeface);
    typeface.reset();
    // only the map holds the reference now, so Remove observes use_count == 1 after erase
    EXPECT_EQ(watcher.use_count(), 1);
    EXPECT_TRUE(instance.Remove(key));
    EXPECT_EQ(instance.Find(key), nullptr);
    EXPECT_TRUE(watcher.expired());
}

/*
 * @tc.name: TypefaceMgrTest004
 * @tc.desc: test Remove while an external reference is alive, cache cleanup is skipped
 * @tc.type: FUNC
 */
HWTEST_F(TypefaceMgrTest, TypefaceMgrTest004, TestSize.Level1)
{
    TypefaceMgr& instance = TypefaceMgr::GetInstance();
    std::shared_ptr<Typeface> typeface = LoadTypeface();
    ASSERT_NE(typeface, nullptr);
    uint32_t uniqueId = typeface->GetUniqueID();
    std::weak_ptr<Typeface> watcher(typeface);
    int keyObj = 0;
    void* key = &keyObj;
    instance.Insert(key, typeface);
    EXPECT_EQ(watcher.use_count(), 2);
    EXPECT_TRUE(instance.Remove(key));
    EXPECT_EQ(instance.Find(key), nullptr);
    EXPECT_EQ(watcher.use_count(), 1);
    EXPECT_EQ(typeface->GetUniqueID(), uniqueId);
    typeface.reset();
    EXPECT_TRUE(watcher.expired());
}

/*
 * @tc.name: TypefaceMgrTest005
 * @tc.desc: test Remove when the stored typeface is null, no dereference happens
 * @tc.type: FUNC
 */
HWTEST_F(TypefaceMgrTest, TypefaceMgrTest005, TestSize.Level1)
{
    TypefaceMgr& instance = TypefaceMgr::GetInstance();
    int keyObj = 0;
    void* key = &keyObj;
    instance.Insert(key, nullptr);
    EXPECT_EQ(instance.Find(key), nullptr);
    EXPECT_TRUE(instance.Remove(key));
    EXPECT_FALSE(instance.Remove(key));
}

class ObjectMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void ObjectMgrTest::SetUpTestCase() {}
void ObjectMgrTest::TearDownTestCase() {}
void ObjectMgrTest::SetUp() {}
void ObjectMgrTest::TearDown() {}

/*
 * @tc.name: ObjectMgrTest001
 * @tc.desc: test AddObject HasObject RemoveObject
 * @tc.type: FUNC
 */
HWTEST_F(ObjectMgrTest, ObjectMgrTest001, TestSize.Level1)
{
    ObjectMgr& instance = ObjectMgr::GetInstance();
    int obj = 0;
    void* handle = &obj;
    EXPECT_FALSE(instance.HasObject(handle));
    instance.AddObject(handle);
    EXPECT_TRUE(instance.HasObject(handle));
    EXPECT_TRUE(instance.RemoveObject(handle));
    EXPECT_FALSE(instance.HasObject(handle));
    EXPECT_FALSE(instance.RemoveObject(handle));
    instance.AddObject(nullptr);
    EXPECT_TRUE(instance.HasObject(nullptr));
    EXPECT_TRUE(instance.RemoveObject(nullptr));
}

/*
 * @tc.name: ObjectMgrTest002
 * @tc.desc: test WithObject with present and absent objects
 * @tc.type: FUNC
 */
HWTEST_F(ObjectMgrTest, ObjectMgrTest002, TestSize.Level1)
{
    ObjectMgr& instance = ObjectMgr::GetInstance();
    int obj = 0;
    void* handle = &obj;
    int other = 0;
    void* absent = &other;
    instance.AddObject(handle);
    bool called = false;
    EXPECT_TRUE(instance.WithObject(handle, [&called, handle](void* object) { called = (object == handle); }));
    EXPECT_TRUE(called);
    EXPECT_FALSE(instance.WithObject(absent, [](void*) {}));
    instance.RemoveObject(handle);
}
} // namespace Drawing
} // namespace Rosen
} // namespace OHOS
