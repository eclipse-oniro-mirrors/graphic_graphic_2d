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
#include <cstdint>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "rs_profiler_archive.h"
#include "rs_profiler_capturedata.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RenderProfilerCaptureDataTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() override {};
    void TearDown() override {};
};

/*
 * @tc.name: TimeTest01
 * @tc.desc: Test CaptureData time read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, TimeTest01, TestSize.Level1)
{
    const float initial = 32.45f;
    RSCaptureData data;
    data.SetTime(initial);
    EXPECT_EQ(initial, data.GetTime());
}

/*
 * @tc.name: FloatPropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, FloatPropertyTest01, TestSize.Level1)
{
    const float initial = 435.542f;
    const std::string name = "Float";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyFloat(name));
}

/*
 * @tc.name: StringPropertyTest01
 * @tc.desc: Test CaptureData string property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, StringPropertyTest01, TestSize.Level1)
{
    const std::string initial = "hello";
    const std::string name = "String";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetProperty(name));
}

/*
 * @tc.name: DoublePropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DoublePropertyTest01, TestSize.Level1)
{
    const double initial = 98.327;
    const std::string name = "Double";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyDouble(name));
}

/*
 * @tc.name: Int16PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Int16PropertyTest01, TestSize.Level1)
{
    const int16_t initial = 2789;
    const std::string name = "Int16";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyInt16(name));
}

/*
 * @tc.name: Uint16PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Uint16PropertyTest01, TestSize.Level1)
{
    const uint16_t initial = 5342;
    const std::string name = "Uint16";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyUint16(name));
}

/*
 * @tc.name: Int8PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Int8PropertyTest01, TestSize.Level1)
{
    const int8_t initial = -7;
    const std::string name = "Int8";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyInt8(name));
}

/*
 * @tc.name: Uint8PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Uint8PropertyTest01, TestSize.Level1)
{
    const uint8_t initial = 86;
    const std::string name = "Uint8";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyUint8(name));
}

/*
 * @tc.name: Int32PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Int32PropertyTest01, TestSize.Level1)
{
    const int32_t initial = 235832;
    const std::string name = "Int32";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyInt32(name));
}

/*
 * @tc.name: Uint64PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Uint64PropertyTest01, TestSize.Level1)
{
    const uint64_t initial = 37258975989;
    const std::string name = "Uint64";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyUint64(name));
}

/*
 * @tc.name: SerializationTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, SerializationTest01, TestSize.Level1)
{
    std::vector<char> buf;
    RSCaptureData initialData;
    RSCaptureData recoveredData;
    initialData.SetTime(78.354f);
    initialData.SetProperty("qwe", 4353);
    initialData.SetProperty("asd", 675.234);
    initialData.SetProperty("zxc", std::string { "important data" });
    initialData.Serialize(buf);

    recoveredData.Deserialize(buf);
    EXPECT_EQ(initialData.time_, recoveredData.time_);
    EXPECT_EQ(initialData.properties_, recoveredData.properties_);
}

/*
 * @tc.name: Uint32PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Uint32PropertyTest01, TestSize.Level1)
{
    const uint32_t initial = 3572989;
    const std::string name = "Uint32";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyUint32(name));
}

/*
 * @tc.name: Int64PropertyTest01
 * @tc.desc: Test CaptureData float property read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, Int64PropertyTest01, TestSize.Level1)
{
    const int64_t initial = -2315235234;
    const std::string name = "Int64";
    RSCaptureData data;
    data.SetProperty(name, initial);
    EXPECT_EQ(initial, data.GetPropertyInt64(name));
}

/*
 * @tc.name: DefaultStateOverwriteAndResetTest01
 * @tc.desc: Verify empty state, SetTime edges, key overwrite isolation and Reset
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DefaultStateOverwriteAndResetTest01, TestSize.Level1)
{
    constexpr float negativeTime = -12.5f;
    constexpr float sampleTime = 16.67f;
    constexpr int32_t updatedValue = 9876;
    RSCaptureData data;
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 0.0f);

    data.SetTime(negativeTime);
    EXPECT_FLOAT_EQ(data.GetTime(), negativeTime);
    EXPECT_TRUE(data.Empty());

    data.SetTime(sampleTime);
    data.SetProperty("metric", std::string("first"));
    data.SetProperty("other", std::string("unchanged"));
    EXPECT_FALSE(data.Empty());
    EXPECT_EQ(data.GetProperty("metric"), "first");

    data.SetProperty("metric", updatedValue);
    EXPECT_EQ(data.GetProperty("metric"), std::to_string(updatedValue));
    EXPECT_EQ(data.GetPropertyInt32("metric"), updatedValue);
    EXPECT_EQ(data.GetProperty("other"), "unchanged");

    data.Reset();
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 0.0f);
    EXPECT_EQ(data.GetProperty("metric"), "0");
}

/*
 * @tc.name: MissingPropertyDefaultValuesTest01
 * @tc.desc: Verify all typed getters return default zero values for absent keys
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, MissingPropertyDefaultValuesTest01, TestSize.Level1)
{
    const std::string missingKey = "non_existent_key";
    RSCaptureData data;

    EXPECT_EQ(data.GetProperty(missingKey), "0");
    EXPECT_FLOAT_EQ(data.GetPropertyFloat(missingKey), 0.0f);
    EXPECT_DOUBLE_EQ(data.GetPropertyDouble(missingKey), 0.0);
    EXPECT_EQ(data.GetPropertyInt8(missingKey), 0);
    EXPECT_EQ(data.GetPropertyUint8(missingKey), 0u);
    EXPECT_EQ(data.GetPropertyInt16(missingKey), 0);
    EXPECT_EQ(data.GetPropertyUint16(missingKey), 0u);
    EXPECT_EQ(data.GetPropertyInt32(missingKey), 0);
    EXPECT_EQ(data.GetPropertyUint32(missingKey), 0u);
    EXPECT_EQ(data.GetPropertyInt64(missingKey), 0);
    EXPECT_EQ(data.GetPropertyUint64(missingKey), 0u);
}

/*
 * @tc.name: IntegerBoundaryValuesTest01
 * @tc.desc: Verify signed and unsigned integer min/max boundary read/write
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, IntegerBoundaryValuesTest01, TestSize.Level1)
{
    constexpr int8_t minI8 = std::numeric_limits<int8_t>::min();
    constexpr int16_t maxI16 = std::numeric_limits<int16_t>::max();
    constexpr int32_t minI32 = std::numeric_limits<int32_t>::min();
    constexpr int64_t maxI64 = std::numeric_limits<int64_t>::max();
    constexpr uint8_t maxU8 = std::numeric_limits<uint8_t>::max();
    constexpr uint16_t maxU16 = std::numeric_limits<uint16_t>::max();
    constexpr uint32_t maxU32 = std::numeric_limits<uint32_t>::max();
    constexpr uint64_t maxU64 = std::numeric_limits<uint64_t>::max();

    RSCaptureData data;
    data.SetProperty("minI8", minI8);
    data.SetProperty("maxI16", maxI16);
    data.SetProperty("minI32", minI32);
    data.SetProperty("maxI64", maxI64);
    data.SetProperty("maxU8", maxU8);
    data.SetProperty("maxU16", maxU16);
    data.SetProperty("maxU32", maxU32);
    data.SetProperty("maxU64", maxU64);

    EXPECT_EQ(data.GetPropertyInt8("minI8"), minI8);
    EXPECT_EQ(data.GetPropertyInt16("maxI16"), maxI16);
    EXPECT_EQ(data.GetPropertyInt32("minI32"), minI32);
    EXPECT_EQ(data.GetPropertyInt64("maxI64"), maxI64);
    EXPECT_EQ(data.GetPropertyUint8("maxU8"), maxU8);
    EXPECT_EQ(data.GetPropertyUint16("maxU16"), maxU16);
    EXPECT_EQ(data.GetPropertyUint32("maxU32"), maxU32);
    EXPECT_EQ(data.GetPropertyUint64("maxU64"), maxU64);
}

/*
 * @tc.name: InvalidAndClampedNumericParsingTest01
 * @tc.desc: Verify numeric parsing fallback on invalid strings and clamping on overflow
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, InvalidAndClampedNumericParsingTest01, TestSize.Level1)
{
    RSCaptureData data;
    data.SetProperty("alpha", std::string("not_a_number"));
    data.SetProperty("trailing", std::string("42abc"));
    data.SetProperty("overflowU16", std::string("70000"));
    data.SetProperty("overflowU32", std::string("5000000000"));
    data.SetProperty("emptyVal", std::string(""));

    EXPECT_EQ(data.GetPropertyInt32("alpha"), 0);
    EXPECT_EQ(data.GetPropertyUint64("alpha"), 0u);
    EXPECT_FLOAT_EQ(data.GetPropertyFloat("alpha"), 0.0f);
    EXPECT_DOUBLE_EQ(data.GetPropertyDouble("alpha"), 0.0);
    EXPECT_EQ(data.GetPropertyInt32("trailing"), 0);
    EXPECT_EQ(data.GetPropertyUint16("overflowU16"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(data.GetPropertyUint32("overflowU32"), std::numeric_limits<uint32_t>::max());
    EXPECT_TRUE(data.GetProperty("emptyVal").empty());
    EXPECT_EQ(data.GetPropertyInt32("emptyVal"), 0);
}

/*
 * @tc.name: PredefinedKeysRoundTripTest01
 * @tc.desc: Verify predefined RS frame, event and telemetry keys roundtrip cleanly
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, PredefinedKeysRoundTripTest01, TestSize.Level1)
{
    constexpr float frameTime = 102.5f;
    constexpr uint64_t frameNum = 4096u;
    constexpr uint64_t vsyncId = 8192u;
    constexpr uint32_t cmdCount = 128u;
    constexpr float cpuTemp = 41.25f;
    constexpr uint32_t gpuFreq = 850000u;

    RSCaptureData source;
    source.SetTime(frameTime);
    source.SetProperty(RSCaptureData::KEY_RS_FRAME_NUMBER, frameNum);
    source.SetProperty(RSCaptureData::KEY_RS_VSYNC_ID, vsyncId);
    source.SetProperty(RSCaptureData::KEY_RS_CMD_COUNT, cmdCount);
    source.SetProperty(RSCaptureData::KEY_EVENT_TYPE, RSCaptureData::VAL_EVENT_TYPE_VSYNC);
    source.SetProperty(RSCaptureData::KEY_CPU_TEMP, cpuTemp);
    source.SetProperty(RSCaptureData::KEY_GPU_FREQ, gpuFreq);

    std::vector<char> buffer;
    EXPECT_TRUE(source.Serialize(buffer));

    RSCaptureData restored;
    EXPECT_TRUE(restored.Deserialize(buffer));
    EXPECT_FLOAT_EQ(restored.GetTime(), frameTime);
    EXPECT_EQ(restored.GetPropertyUint64(RSCaptureData::KEY_RS_FRAME_NUMBER), frameNum);
    EXPECT_EQ(restored.GetPropertyUint64(RSCaptureData::KEY_RS_VSYNC_ID), vsyncId);
    EXPECT_EQ(restored.GetPropertyUint32(RSCaptureData::KEY_RS_CMD_COUNT), cmdCount);
    EXPECT_EQ(restored.GetProperty(RSCaptureData::KEY_EVENT_TYPE), RSCaptureData::VAL_EVENT_TYPE_VSYNC);
    EXPECT_FLOAT_EQ(restored.GetPropertyFloat(RSCaptureData::KEY_CPU_TEMP), cpuTemp);
    EXPECT_EQ(restored.GetPropertyUint32(RSCaptureData::KEY_GPU_FREQ), gpuFreq);
}

/*
 * @tc.name: EmptyAndOverwriteDeserializeTest01
 * @tc.desc: Verify Deserialize clears stale state for both empty and populated payloads
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, EmptyAndOverwriteDeserializeTest01, TestSize.Level1)
{
    constexpr float staleTime = 99.5f;
    constexpr float freshTime = 25.5f;
    RSCaptureData emptySource;
    std::vector<char> emptyPayload;
    EXPECT_TRUE(emptySource.Serialize(emptyPayload));
    EXPECT_FALSE(emptyPayload.empty());

    RSCaptureData target;
    target.SetTime(staleTime);
    target.SetProperty("stale_key", std::string("stale_val"));
    EXPECT_TRUE(target.Deserialize(emptyPayload));
    EXPECT_TRUE(target.Empty());
    EXPECT_FLOAT_EQ(target.GetTime(), 0.0f);

    RSCaptureData freshSource;
    freshSource.SetTime(freshTime);
    freshSource.SetProperty("fresh_key", std::string("fresh_val"));
    std::vector<char> freshPayload;
    EXPECT_TRUE(freshSource.Serialize(freshPayload));

    target.SetProperty("stale_key", std::string("stale_val"));
    EXPECT_TRUE(target.Deserialize(freshPayload));
    EXPECT_FLOAT_EQ(target.GetTime(), freshTime);
    EXPECT_EQ(target.GetProperty("fresh_key"), "fresh_val");
    EXPECT_EQ(target.GetProperty("stale_key"), "0");
}

/*
 * @tc.name: DeserializeInvalidBufferTest01
 * @tc.desc: Verify Deserialize fails gracefully on empty, short or truncated buffers
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DeserializeInvalidBufferTest01, TestSize.Level1)
{
    constexpr size_t shortBytes = 2u;
    constexpr size_t halfDivisor = 2u;
    constexpr float sampleTime = 5.25f;
    RSCaptureData target;
    target.SetTime(sampleTime);
    target.SetProperty("existing", std::string("value"));

    std::vector<char> emptyBuf;
    EXPECT_FALSE(target.Deserialize(emptyBuf));
    EXPECT_TRUE(target.Empty());
    EXPECT_FLOAT_EQ(target.GetTime(), 0.0f);

    std::vector<char> shortBuf(shortBytes, 0);
    EXPECT_FALSE(target.Deserialize(shortBuf));

    RSCaptureData source;
    source.SetTime(sampleTime);
    source.SetProperty("key_a", std::string("val_a"));
    std::vector<char> fullBuf;
    EXPECT_TRUE(source.Serialize(fullBuf));
    ASSERT_GT(fullBuf.size(), shortBytes);

    std::vector<char> halfBuf(
        fullBuf.begin(), fullBuf.begin() + static_cast<std::ptrdiff_t>(fullBuf.size() / halfDivisor));
    EXPECT_FALSE(target.Deserialize(halfBuf));
}

/*
 * @tc.name: DeserializeCountAndMidEntryErrorsTest01
 * @tc.desc: Verify Deserialize rejects count above maxCount and mid-entry truncation
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DeserializeCountAndMidEntryErrorsTest01, TestSize.Level1)
{
    constexpr float sampleTime = 1.5f;
    constexpr size_t invalidCount = 1025u;
    constexpr size_t declaredCount = 2u;
    std::vector<char> overflowBuf;
    DataWriter overflowWriter(overflowBuf);
    float time = sampleTime;
    size_t count = invalidCount;
    overflowWriter.Serialize(time).Serialize(count);

    RSCaptureData data;
    EXPECT_FALSE(data.Deserialize(overflowBuf));
    EXPECT_TRUE(data.Empty());

    std::vector<char> midTruncBuf;
    DataWriter midWriter(midTruncBuf);
    count = declaredCount;
    std::string key = "only_one_key";
    std::string val = "only_one_val";
    midWriter.Serialize(time).Serialize(count).Serialize(key).Serialize(val);
    EXPECT_FALSE(data.Deserialize(midTruncBuf));
}

/*
 * @tc.name: DeserializeSkipsEmptyKeyTest01
 * @tc.desc: Verify Deserialize ignores empty-key entries while keeping valid entries
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DeserializeSkipsEmptyKeyTest01, TestSize.Level1)
{
    constexpr float sampleTime = 3.5f;
    constexpr size_t entryCount = 2u;
    std::vector<char> buffer;
    DataWriter writer(buffer);
    float time = sampleTime;
    size_t count = entryCount;
    std::string emptyKey;
    std::string ignoredVal = "should_be_skipped";
    std::string validKey = "valid_key";
    std::string validVal = "kept_value";
    writer.Serialize(time).Serialize(count);
    writer.Serialize(emptyKey).Serialize(ignoredVal);
    writer.Serialize(validKey).Serialize(validVal);

    RSCaptureData data;
    EXPECT_TRUE(data.Deserialize(buffer));
    EXPECT_FLOAT_EQ(data.GetTime(), sampleTime);
    EXPECT_EQ(data.GetProperty(""), "0");
    EXPECT_EQ(data.GetProperty(validKey), validVal);
}

/*
 * @tc.name: DirectArchiveAndSpecialStringsTest01
 * @tc.desc: Verify Serialize(Archive&) and special string payloads roundtrip intact
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderProfilerCaptureDataTest, DirectArchiveAndSpecialStringsTest01, TestSize.Level1)
{
    constexpr float sampleTime = 44.25f;
    constexpr size_t longLength = 256u;
    const std::string multilineVal = "line1\nline2\tindented";
    const std::string jsonVal = R"({"frame":10,"dirty":[0,0,1080,1920]})";
    const std::string longVal(longLength, 'x');

    RSCaptureData source;
    source.SetTime(sampleTime);
    source.SetProperty("empty", std::string(""));
    source.SetProperty("multiline", multilineVal);
    source.SetProperty("json", jsonVal);
    source.SetProperty("long", longVal);

    std::stringstream stream;
    StringStreamWriter streamWriter(stream);
    EXPECT_TRUE(source.Serialize(streamWriter));

    RSCaptureData restored;
    StringStreamReader streamReader(stream);
    EXPECT_TRUE(restored.Serialize(streamReader));
    EXPECT_FLOAT_EQ(restored.GetTime(), sampleTime);
    EXPECT_TRUE(restored.GetProperty("empty").empty());
    EXPECT_EQ(restored.GetProperty("multiline"), multilineVal);
    EXPECT_EQ(restored.GetProperty("json"), jsonVal);
    EXPECT_EQ(restored.GetProperty("long"), longVal);
}
} // namespace OHOS::Rosen
