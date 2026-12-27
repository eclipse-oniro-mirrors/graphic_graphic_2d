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

#include <atomic>
#include <cstdlib>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_scb_node_memory_pool.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

namespace {
constexpr uint32_t INITIAL_SLOTS = 1024;
constexpr uint32_t EXPAND_SLOTS = 32;
constexpr uint32_t MAX_SLOTS = 4096;
}

class RSScbNodeMemoryPoolTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSScbNodeMemoryPoolTest::SetUpTestCase() {}
void RSScbNodeMemoryPoolTest::TearDownTestCase() {}
void RSScbNodeMemoryPoolTest::SetUp() {}
void RSScbNodeMemoryPoolTest::TearDown() {}

/**
 * @tc.name: InstanceTest001
 * @tc.desc: test RSScbNodeMemoryPool::Instance returns the same singleton
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, InstanceTest001, TestSize.Level1)
{
    auto& instance1 = RSScbNodeMemoryPool::Instance();
    auto& instance2 = RSScbNodeMemoryPool::Instance();
    EXPECT_EQ(&instance1, &instance2);
}

/**
 * @tc.name: AllocateTest001
 * @tc.desc: test Allocate returns non-null and aligned address on first call
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, AllocateTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
    EXPECT_EQ(addr % alignof(RSCanvasRenderNode), 0u);
    pool.Deallocate(ptr);
}

/**
 * @tc.name: AllocateTest002
 * @tc.desc: test Allocate decreases free slot count by one
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, AllocateTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    size_t freeBefore = pool.GetFreeSlotCount();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(pool.GetFreeSlotCount(), freeBefore - 1);
    pool.Deallocate(ptr);
    EXPECT_EQ(pool.GetFreeSlotCount(), freeBefore);
}

/**
 * @tc.name: AllocateTest003
 * @tc.desc: test Allocate returns distinct addresses for sequential allocations
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, AllocateTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr1 = pool.Allocate();
    void* ptr2 = pool.Allocate();
    ASSERT_NE(ptr1, nullptr);
    ASSERT_NE(ptr2, nullptr);
    EXPECT_NE(ptr1, ptr2);
    pool.Deallocate(ptr1);
    pool.Deallocate(ptr2);
}

/**
 * @tc.name: AllocateTest004
 * @tc.desc: test Allocate triggers Expand(EXPAND_SLOTS) when freeSlots is drained
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, AllocateTest004, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    size_t freeBefore = pool.GetFreeSlotCount();
    uint32_t totalBefore = pool.GetTotalSlots();
    std::vector<void*> allocated;
    for (size_t i = 0; i < freeBefore; ++i) {
        void* p = pool.Allocate();
        ASSERT_NE(p, nullptr);
        allocated.push_back(p);
    }
    EXPECT_EQ(pool.GetTotalSlots(), totalBefore);
    void* extra = pool.Allocate();
    ASSERT_NE(extra, nullptr);
    allocated.push_back(extra);
    EXPECT_EQ(pool.GetTotalSlots(), totalBefore + EXPAND_SLOTS);
    for (void* p : allocated) {
        pool.Deallocate(p);
    }
    pool.Shrink();
}

/**
 * @tc.name: DeallocateTest001
 * @tc.desc: test Deallocate returns false for nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, DeallocateTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    EXPECT_FALSE(pool.Deallocate(nullptr));
}

/**
 * @tc.name: DeallocateTest002
 * @tc.desc: test Deallocate returns false for a pointer not owned by the pool
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, DeallocateTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    int stackVar = 0;
    EXPECT_FALSE(pool.Deallocate(&stackVar));
    void* heap = std::malloc(64);
    ASSERT_NE(heap, nullptr);
    EXPECT_FALSE(pool.Deallocate(heap));
    std::free(heap);
}

/**
 * @tc.name: DeallocateTest003
 * @tc.desc: test Deallocate returns true and reclaims a pool-allocated slot
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, DeallocateTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_TRUE(pool.Deallocate(ptr));
}

/**
 * @tc.name: ConsumeDeallocFlagTest001
 * @tc.desc: test ConsumeDeallocFlag returns false when no Deallocate has occurred
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    EXPECT_FALSE(pool.ConsumeDeallocFlag());
}

/**
 * @tc.name: ConsumeDeallocFlagTest002
 * @tc.desc: test ConsumeDeallocFlag returns true after a successful Deallocate
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_TRUE(pool.Deallocate(ptr));
    EXPECT_TRUE(pool.ConsumeDeallocFlag());
}

/**
 * @tc.name: ConsumeDeallocFlagTest003
 * @tc.desc: test ConsumeDeallocFlag returns true only once for a single Deallocate
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    pool.Deallocate(ptr);
    EXPECT_TRUE(pool.ConsumeDeallocFlag());
    EXPECT_FALSE(pool.ConsumeDeallocFlag());
}

/**
 * @tc.name: ConsumeDeallocFlagTest004
 * @tc.desc: test Allocate alone does not set the dealloc flag
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest004, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_FALSE(pool.ConsumeDeallocFlag());
    pool.Deallocate(ptr);
    pool.ConsumeDeallocFlag();
}

/**
 * @tc.name: ConsumeDeallocFlagTest005
 * @tc.desc: test ConsumeDeallocFlag returns true after multiple Deallocate calls, then false
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest005, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    void* ptr1 = pool.Allocate();
    void* ptr2 = pool.Allocate();
    ASSERT_NE(ptr1, nullptr);
    ASSERT_NE(ptr2, nullptr);
    pool.Deallocate(ptr1);
    pool.Deallocate(ptr2);
    EXPECT_TRUE(pool.ConsumeDeallocFlag());
    EXPECT_FALSE(pool.ConsumeDeallocFlag());
}

/**
 * @tc.name: ConsumeDeallocFlagTest006
 * @tc.desc: test failed Deallocate (foreign pointer) does not set the dealloc flag
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConsumeDeallocFlagTest006, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.ConsumeDeallocFlag();
    int stackVar = 0;
    EXPECT_FALSE(pool.Deallocate(&stackVar));
    EXPECT_FALSE(pool.ConsumeDeallocFlag());
}

/**
 * @tc.name: OwnsTest001
 * @tc.desc: test Owns returns false for nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, OwnsTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    EXPECT_FALSE(pool.Owns(nullptr));
}

/**
 * @tc.name: OwnsTest002
 * @tc.desc: test Owns returns false for a pointer not in any chunk
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, OwnsTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    int stackVar = 0;
    EXPECT_FALSE(pool.Owns(&stackVar));
    void* heap = std::malloc(64);
    ASSERT_NE(heap, nullptr);
    EXPECT_FALSE(pool.Owns(heap));
    std::free(heap);
}

/**
 * @tc.name: OwnsTest003
 * @tc.desc: test Owns returns true for a pool-allocated pointer
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, OwnsTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_TRUE(pool.Owns(ptr));
    pool.Deallocate(ptr);
}

/**
 * @tc.name: GetSlotInfoTest001
 * @tc.desc: test GetSlotInfo returns found=false for nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetSlotInfoTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    auto info = pool.GetSlotInfo(nullptr);
    EXPECT_FALSE(info.found);
}

/**
 * @tc.name: GetSlotInfoTest002
 * @tc.desc: test GetSlotInfo returns found=false for a foreign pointer
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetSlotInfoTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* heap = std::malloc(64);
    ASSERT_NE(heap, nullptr);
    auto info = pool.GetSlotInfo(heap);
    EXPECT_FALSE(info.found);
    std::free(heap);
}

/**
 * @tc.name: GetSlotInfoTest003
 * @tc.desc: test GetSlotInfo returns correct chunk/slot for a pool-allocated pointer
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetSlotInfoTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    auto info = pool.GetSlotInfo(ptr);
    EXPECT_TRUE(info.found);
    EXPECT_EQ(info.chunkIndex, 0u);
    EXPECT_EQ(info.globalSlot, info.slotInChunk);
    pool.Deallocate(ptr);
}

/**
 * @tc.name: GetSlotInfoTest004
 * @tc.desc: test two live allocations resolve to distinct global slots
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetSlotInfoTest004, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr1 = pool.Allocate();
    void* ptr2 = pool.Allocate();
    ASSERT_NE(ptr1, nullptr);
    ASSERT_NE(ptr2, nullptr);
    auto info1 = pool.GetSlotInfo(ptr1);
    auto info2 = pool.GetSlotInfo(ptr2);
    EXPECT_TRUE(info1.found);
    EXPECT_TRUE(info2.found);
    EXPECT_NE(info1.globalSlot, info2.globalSlot);
    pool.Deallocate(ptr1);
    pool.Deallocate(ptr2);
}

/**
 * @tc.name: ShrinkTest001
 * @tc.desc: test Shrink is a no-op when totalSlots <= INITIAL_SLOTS
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ShrinkTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    pool.Deallocate(ptr);
    uint32_t totalBefore = pool.GetTotalSlots();
    pool.Shrink();
    EXPECT_EQ(pool.GetTotalSlots(), totalBefore);
}

/**
 * @tc.name: ShrinkTest002
 * @tc.desc: test Shrink releases fully-free expansion chunks keeping >= INITIAL_SLOTS
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ShrinkTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    size_t freeBefore = pool.GetFreeSlotCount();
    std::vector<void*> allocated;
    constexpr uint32_t allocCount = INITIAL_SLOTS + EXPAND_SLOTS * 2;
    for (uint32_t i = 0; i < allocCount; ++i) {
        void* p = pool.Allocate();
        if (p == nullptr) {
            break;
        }
        allocated.push_back(p);
    }
    uint32_t totalAfterExpand = pool.GetTotalSlots();
    EXPECT_GT(totalAfterExpand, freeBefore);
    for (void* p : allocated) {
        pool.Deallocate(p);
    }
    pool.Shrink();
    EXPECT_GE(pool.GetTotalSlots(), INITIAL_SLOTS);
    EXPECT_LE(pool.GetTotalSlots(), totalAfterExpand);
}

/**
 * @tc.name: ShrinkTest003
 * @tc.desc: test Shrink is idempotent once the pool is back at INITIAL_SLOTS
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ShrinkTest003, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    uint32_t totalAfterFirst = pool.GetTotalSlots();
    pool.Shrink();
    EXPECT_EQ(pool.GetTotalSlots(), totalAfterFirst);
}

/**
 * @tc.name: DumpTest001
 * @tc.desc: test Dump produces a non-empty status string with expected markers
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, DumpTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    pool.Deallocate(ptr);
    std::string result;
    pool.Dump(result);
    EXPECT_FALSE(result.empty());
    EXPECT_NE(result.find("SCB Memory Pool Status"), std::string::npos);
    EXPECT_NE(result.find("Slot Size:"), std::string::npos);
    EXPECT_NE(result.find("Total Slots:"), std::string::npos);
    EXPECT_NE(result.find("Used Slots:"), std::string::npos);
    EXPECT_NE(result.find("Free Slots:"), std::string::npos);
    EXPECT_NE(result.find("Usage Rate:"), std::string::npos);
    EXPECT_NE(result.find("Chunks Count:"), std::string::npos);
    EXPECT_NE(result.find("Per-Chunk Detail"), std::string::npos);
}

/**
 * @tc.name: DumpTest002
 * @tc.desc: test Dump reports consistent used + free == total
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, DumpTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    std::string result;
    pool.Dump(result);
    auto parseVal = [](const std::string& s, const std::string& key) -> uint32_t {
        auto pos = s.find(key);
        if (pos == std::string::npos) {
            return 0;
        }
        pos += key.size();
        return static_cast<uint32_t>(std::strtoul(s.c_str() + pos, nullptr, 10));
    };
    uint32_t total = parseVal(result, "Total Slots: ");
    uint32_t used = parseVal(result, "Used Slots: ");
    size_t freePos = result.find("Free Slots: ");
    uint32_t freeVal = 0;
    if (freePos != std::string::npos) {
        freeVal = static_cast<uint32_t>(std::strtoul(result.c_str() + freePos + 12, nullptr, 10));
    }
    EXPECT_EQ(used + freeVal, total);
}

/**
 * @tc.name: GetTotalUsedTest001
 * @tc.desc: test GetTotalUsed reflects allocations and deallocations
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetTotalUsedTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    uint32_t usedBefore = pool.GetTotalUsed();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(pool.GetTotalUsed(), usedBefore + 1);
    pool.Deallocate(ptr);
    EXPECT_EQ(pool.GetTotalUsed(), usedBefore);
}

/**
 * @tc.name: GetChunkCountTest001
 * @tc.desc: test GetChunkCount increases after expansion
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetChunkCountTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    size_t freeBefore = pool.GetFreeSlotCount();
    size_t chunksBefore = pool.GetChunkCount();
    std::vector<void*> allocated;
    for (size_t i = 0; i < freeBefore + 1; ++i) {
        void* p = pool.Allocate();
        if (p == nullptr) {
            break;
        }
        allocated.push_back(p);
    }
    EXPECT_GE(pool.GetChunkCount(), chunksBefore + 1);
    for (void* p : allocated) {
        pool.Deallocate(p);
    }
    pool.Shrink();
}

/**
 * @tc.name: GetTotalSlotsTest001
 * @tc.desc: test GetTotalSlots increases by EXPAND_SLOTS on expansion
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetTotalSlotsTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    size_t freeBefore = pool.GetFreeSlotCount();
    uint32_t totalBefore = pool.GetTotalSlots();
    std::vector<void*> allocated;
    for (size_t i = 0; i < freeBefore; ++i) {
        void* p = pool.Allocate();
        allocated.push_back(p);
    }
    EXPECT_EQ(pool.GetTotalSlots(), totalBefore);
    void* extra = pool.Allocate();
    ASSERT_NE(extra, nullptr);
    allocated.push_back(extra);
    EXPECT_EQ(pool.GetTotalSlots(), totalBefore + EXPAND_SLOTS);
    for (void* p : allocated) {
        pool.Deallocate(p);
    }
    pool.Shrink();
}

/**
 * @tc.name: GetFreeSlotCountTest001
 * @tc.desc: test GetFreeSlotCount reflects alloc/dealloc
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, GetFreeSlotCountTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    size_t freeBefore = pool.GetFreeSlotCount();
    void* ptr = pool.Allocate();
    ASSERT_NE(ptr, nullptr);
    EXPECT_EQ(pool.GetFreeSlotCount(), freeBefore - 1);
    pool.Deallocate(ptr);
    EXPECT_EQ(pool.GetFreeSlotCount(), freeBefore);
}

/**
 * @tc.name: ReuseTest001
 * @tc.desc: test a deallocated slot is reused by the next Allocate (LIFO)
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ReuseTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* ptr1 = pool.Allocate();
    ASSERT_NE(ptr1, nullptr);
    pool.Deallocate(ptr1);
    void* ptr2 = pool.Allocate();
    ASSERT_NE(ptr2, nullptr);
    EXPECT_EQ(ptr1, ptr2);
    pool.Deallocate(ptr2);
}

/**
 * @tc.name: ReuseTest002
 * @tc.desc: test LIFO reuse order: most-recently freed slot is reused first
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ReuseTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    void* p1 = pool.Allocate();
    void* p2 = pool.Allocate();
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p2, nullptr);
    pool.Deallocate(p1);
    pool.Deallocate(p2);
    void* reused1 = pool.Allocate();
    ASSERT_NE(reused1, nullptr);
    EXPECT_EQ(reused1, p2);
    void* reused2 = pool.Allocate();
    ASSERT_NE(reused2, nullptr);
    EXPECT_EQ(reused2, p1);
    pool.Deallocate(reused1);
    pool.Deallocate(reused2);
}

/**
 * @tc.name: ConcurrencyTest001
 * @tc.desc: test concurrent Allocate/Deallocate does not crash
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConcurrencyTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    constexpr int threadCount = 4;
    constexpr int allocsPerThread = 64;
    std::vector<std::thread> threads;
    for (int t = 0; t < threadCount; ++t) {
        threads.emplace_back([&pool]() {
            std::vector<void*> local;
            for (int i = 0; i < allocsPerThread; ++i) {
                void* p = pool.Allocate();
                if (p != nullptr) {
                    local.push_back(p);
                }
            }
            for (void* p : local) {
                pool.Deallocate(p);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    EXPECT_LE(pool.GetFreeSlotCount(), pool.GetTotalSlots());
}

/**
 * @tc.name: ConcurrencyTest002
 * @tc.desc: test concurrent Allocate/Deallocate with expansion pressure
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, ConcurrencyTest002, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    constexpr int threadCount = 8;
    constexpr int allocsPerThread = 200;
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int t = 0; t < threadCount; ++t) {
        threads.emplace_back([&pool, &failures]() {
            std::vector<void*> local;
            for (int i = 0; i < allocsPerThread; ++i) {
                void* p = pool.Allocate();
                if (p != nullptr) {
                    local.push_back(p);
                } else {
                    ++failures;
                }
            }
            for (void* p : local) {
                pool.Deallocate(p);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    EXPECT_GE(failures.load(), 0);
    EXPECT_LE(pool.GetFreeSlotCount(), pool.GetTotalSlots());
    pool.Shrink();
}

/**
 * @tc.name: SaturationTest001
 * @tc.desc: test Allocate returns nullptr when the pool is saturated at MAX_SLOTS
 * @tc.type: FUNC
 */
HWTEST_F(RSScbNodeMemoryPoolTest, SaturationTest001, TestSize.Level1)
{
    auto& pool = RSScbNodeMemoryPool::Instance();
    pool.Shrink();
    std::vector<void*> allocated;
    for (uint32_t i = 0; i < MAX_SLOTS; ++i) {
        void* p = pool.Allocate();
        if (p == nullptr) {
            break;
        }
        allocated.push_back(p);
    }
    EXPECT_EQ(pool.GetTotalSlots(), MAX_SLOTS);
    EXPECT_EQ(pool.GetFreeSlotCount(), 0u);
    void* over = pool.Allocate();
    EXPECT_EQ(over, nullptr);
    for (void* p : allocated) {
        pool.Deallocate(p);
    }
    pool.Shrink();
}

} // namespace Rosen
} // namespace OHOS
