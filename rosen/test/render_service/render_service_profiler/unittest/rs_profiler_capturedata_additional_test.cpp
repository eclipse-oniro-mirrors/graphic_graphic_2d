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

#include <array>
#include <limits>
#include <utility>

#include "gtest/gtest.h"
#include "rs_profiler_archive.h"
#include "rs_profiler_capturedata.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSProfilerCaptureDataAdditionalTest : public testing::Test {};

HWTEST_F(RSProfilerCaptureDataAdditionalTest, MissingPropertiesUseZeroDefaults, testing::ext::TestSize.Level1)
{
    const RSCaptureData data;

    EXPECT_EQ(data.GetProperty("missing"), "0");
    EXPECT_FLOAT_EQ(data.GetPropertyFloat("missing"), 0.0f);
    EXPECT_DOUBLE_EQ(data.GetPropertyDouble("missing"), 0.0);
    EXPECT_EQ(data.GetPropertyInt32("missing"), 0);
    EXPECT_EQ(data.GetPropertyUint64("missing"), 0U);
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, SettingSamePropertyReplacesPreviousValue, testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetProperty("frame", std::string { "1" });
    data.SetProperty("frame", std::string { "2" });

    EXPECT_EQ(data.GetProperty("frame"), "2");
    EXPECT_EQ(data.GetPropertyInt32("frame"), 2);
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, ResetClearsTimeAndProperties, testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetTime(17.5f);
    data.SetProperty("frame", std::string { "12" });

    data.Reset();

    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 0.0f);
    EXPECT_EQ(data.GetProperty("frame"), "0");
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, SerializationPreservesEmbeddedNullBytes, testing::ext::TestSize.Level1)
{
    const std::string value("left\0right", 10);
    RSCaptureData original;
    original.SetProperty("binary", value);
    std::vector<char> buffer;
    ASSERT_TRUE(original.Serialize(buffer));

    RSCaptureData recovered;
    ASSERT_TRUE(recovered.Deserialize(buffer));

    EXPECT_EQ(recovered.GetProperty("binary"), value);
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DeserializationOfTruncatedHeaderResetsObject, testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetTime(9.0f);
    data.SetProperty("existing", std::string { "value" });

    EXPECT_FALSE(data.Deserialize({}));
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 0.0f);
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, EmptyPropertyNameIsNotRestored, testing::ext::TestSize.Level1)
{
    RSCaptureData original;
    original.SetProperty("", std::string { "ignored" });
    original.SetProperty("kept", std::string { "value" });
    std::vector<char> buffer;
    ASSERT_TRUE(original.Serialize(buffer));

    RSCaptureData recovered;
    ASSERT_TRUE(recovered.Deserialize(buffer));

    EXPECT_EQ(recovered.GetProperty(""), "0");
    EXPECT_EQ(recovered.GetProperty("kept"), "value");
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DeserializationRejectsPropertyCountAboveLimit, testing::ext::TestSize.Level1)
{
    std::vector<char> buffer;
    DataWriter writer(buffer);
    float time = 3.5f;
    size_t propertyCount = 1025;
    writer.Serialize(time).Serialize(propertyCount);
    RSCaptureData data;
    data.SetTime(9.0f);
    data.SetProperty("existing", std::string { "value" });

    EXPECT_FALSE(data.Deserialize(buffer));
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), time);
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DeserializationRejectsTruncatedPropertyValue, testing::ext::TestSize.Level1)
{
    std::vector<char> buffer;
    DataWriter writer(buffer);
    float time = 4.0f;
    size_t propertyCount = 1;
    size_t nameLength = 4;
    char name[] = { 'n', 'a', 'm', 'e' };
    size_t valueLength = 5;
    char value[] = { 'v', 'a' };
    writer.Serialize(time).Serialize(propertyCount).Serialize(nameLength);
    writer.Serialize(name, sizeof(name));
    writer.Serialize(valueLength).Serialize(value, sizeof(value));

    RSCaptureData data;
    EXPECT_FALSE(data.Deserialize(buffer));
    EXPECT_TRUE(data.Empty());
    EXPECT_EQ(data.GetProperty("name"), "0");
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, TypedGettersCoverSignedUnsignedAndFloatingBoundaries,
    testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetProperty("int8-min", std::string { "-128" });
    data.SetProperty("int16-max", std::string { "32767" });
    data.SetProperty("int32-min", std::string { "-2147483648" });
    data.SetProperty("int64-min", std::string { "-9223372036854775808" });
    data.SetProperty("uint8-max", std::string { "255" });
    data.SetProperty("uint16-max", std::string { "65535" });
    data.SetProperty("uint32-max", std::string { "4294967295" });
    data.SetProperty("uint64-max", std::string { "18446744073709551615" });
    data.SetProperty("float", std::string { "1.25e-2" });
    data.SetProperty("double", std::string { "-3.125e2" });
    EXPECT_EQ(data.GetPropertyInt8("int8-min"), std::numeric_limits<int8_t>::min());
    EXPECT_EQ(data.GetPropertyInt16("int16-max"), std::numeric_limits<int16_t>::max());
    EXPECT_EQ(data.GetPropertyInt32("int32-min"), std::numeric_limits<int32_t>::min());
    EXPECT_EQ(data.GetPropertyInt64("int64-min"), std::numeric_limits<int64_t>::min());
    EXPECT_EQ(data.GetPropertyUint8("uint8-max"), std::numeric_limits<uint8_t>::max());
    EXPECT_EQ(data.GetPropertyUint16("uint16-max"), std::numeric_limits<uint16_t>::max());
    EXPECT_EQ(data.GetPropertyUint32("uint32-max"), std::numeric_limits<uint32_t>::max());
    EXPECT_EQ(data.GetPropertyUint64("uint64-max"), std::numeric_limits<uint64_t>::max());
    EXPECT_FLOAT_EQ(data.GetPropertyFloat("float"), 0.0125f);
    EXPECT_DOUBLE_EQ(data.GetPropertyDouble("double"), -312.5);
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, TypedPropertiesSurviveSerializationAsText, testing::ext::TestSize.Level1)
{
    RSCaptureData source;
    source.SetTime(16.75f);
    source.SetProperty("signed", std::numeric_limits<int64_t>::min());
    source.SetProperty("unsigned", std::numeric_limits<uint64_t>::max());
    source.SetProperty("float", 0.125f);
    source.SetProperty("double", -0.0625);
    source.SetProperty("text", std::string { "frame-complete" });
    std::vector<char> buffer;
    ASSERT_TRUE(source.Serialize(buffer));
    RSCaptureData restored;
    ASSERT_TRUE(restored.Deserialize(buffer));
    EXPECT_FLOAT_EQ(restored.GetTime(), 16.75f);
    EXPECT_EQ(restored.GetPropertyInt64("signed"), std::numeric_limits<int64_t>::min());
    EXPECT_EQ(restored.GetPropertyUint64("unsigned"), std::numeric_limits<uint64_t>::max());
    EXPECT_FLOAT_EQ(restored.GetPropertyFloat("float"), 0.125f);
    EXPECT_DOUBLE_EQ(restored.GetPropertyDouble("double"), -0.0625);
    EXPECT_EQ(restored.GetProperty("text"), "frame-complete");
    EXPECT_EQ(restored.GetProperty("absent"), "0");
    EXPECT_FALSE(restored.Empty());
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, EmptyAndCaseDistinctPropertyNamesRemainIndependent,
    testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetProperty("", std::string { "empty-key" });
    data.SetProperty("Frame", std::string { "upper" });
    data.SetProperty("frame", std::string { "lower" });
    EXPECT_EQ(data.GetProperty(""), "empty-key");
    EXPECT_EQ(data.GetProperty("Frame"), "upper");
    EXPECT_EQ(data.GetProperty("frame"), "lower");
    EXPECT_EQ(data.GetProperty("FRAME"), "0");
    EXPECT_FALSE(data.Empty());
    data.Reset();
    EXPECT_TRUE(data.Empty());
    EXPECT_EQ(data.GetProperty(""), "0");
    EXPECT_EQ(data.GetProperty("Frame"), "0");
    EXPECT_EQ(data.GetProperty("frame"), "0");
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, ExactlyMaximumPropertyCountCanBeRestored, testing::ext::TestSize.Level1)
{
    RSCaptureData source;
    for (size_t index = 0; index < 1024; ++index) {
        source.SetProperty("property-" + std::to_string(index), std::to_string(index));
    }
    std::vector<char> buffer;
    ASSERT_TRUE(source.Serialize(buffer));
    RSCaptureData restored;
    ASSERT_TRUE(restored.Deserialize(buffer));
    EXPECT_EQ(restored.GetProperty("property-0"), "0");
    EXPECT_EQ(restored.GetProperty("property-511"), "511");
    EXPECT_EQ(restored.GetProperty("property-1023"), "1023");
    EXPECT_EQ(restored.GetPropertyInt32("property-1023"), 1023);
    EXPECT_EQ(restored.GetProperty("missing"), "0");
}

HWTEST_F(
    RSProfilerCaptureDataTest, ResetRemainsIdempotentAndTimeAloneDoesNotAddProperties, testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetTime(42.0f);
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 42.0f);
    data.SetProperty("active", std::string { "yes" });
    data.Reset();
    data.Reset();
    EXPECT_TRUE(data.Empty());
    EXPECT_FLOAT_EQ(data.GetTime(), 0.0f);
    EXPECT_EQ(data.GetProperty("active"), "0");
}

HWTEST_F(
    RSProfilerCaptureDataTest, Int32ConversionMatrixRejectsPartialAndMalformedValues, testing::ext::TestSize.Level1)
{
    const std::array<std::pair<std::string, int32_t>, 13> cases { { { "0", 0 }, { "1", 1 }, { "-1", -1 }, { "+17", 17 },
        { " 23", 23 }, { "2147483647", std::numeric_limits<int32_t>::max() },
        { "-2147483648", std::numeric_limits<int32_t>::min() }, { "2147483648", std::numeric_limits<int32_t>::max() },
        { "-2147483649", std::numeric_limits<int32_t>::min() }, { "", 0 }, { "word", 0 }, { "12tail", 0 },
        { "7.5", 0 } } };
    RSCaptureData data;
    for (size_t index = 0; index < cases.size(); ++index) {
        const std::string property = "int32-" + std::to_string(index);
        data.SetProperty(property, cases[index].first);
        EXPECT_EQ(data.GetPropertyInt32(property), cases[index].second);
    }
    EXPECT_EQ(data.GetPropertyInt32("not-set"), 0);
    EXPECT_EQ(data.GetProperty("int32-0"), "0");
    EXPECT_EQ(data.GetProperty("int32-12"), "7.5");
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, SerializeAfterMutationCapturesCurrentSnapshot, testing::ext::TestSize.Level1)
{
    RSCaptureData data;
    data.SetTime(1.0f);
    data.SetProperty("frame", std::string { "old" });
    std::vector<char> buffer;
    ASSERT_TRUE(data.Serialize(buffer));
    const std::vector<char> firstSnapshot = buffer;

    data.SetTime(2.0f);
    data.SetProperty("frame", std::string { "new" });
    data.SetProperty("added", std::string { "value" });
    std::vector<char> currentSnapshot;
    ASSERT_TRUE(data.Serialize(currentSnapshot));

    RSCaptureData previous;
    ASSERT_TRUE(previous.Deserialize(firstSnapshot));
    EXPECT_FLOAT_EQ(previous.GetTime(), 1.0f);
    EXPECT_EQ(previous.GetProperty("frame"), "old");

    RSCaptureData restored;
    ASSERT_TRUE(restored.Deserialize(currentSnapshot));
    EXPECT_FLOAT_EQ(restored.GetTime(), 2.0f);
    EXPECT_EQ(restored.GetProperty("frame"), "new");
    EXPECT_EQ(restored.GetProperty("added"), "value");
    EXPECT_EQ(restored.properties_.size(), 2u);
    EXPECT_NE(currentSnapshot, firstSnapshot);
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DuplicateSerializedNamesKeepFirstDecodedValue, testing::ext::TestSize.Level1)
{
    std::vector<char> buffer;
    DataWriter writer(buffer);
    float time = 3.0f;
    size_t propertyCount = 3;
    std::string duplicateName = "same";
    std::string firstValue = "first";
    std::string secondValue = "second";
    std::string otherName = "other";
    std::string otherValue = "third";
    writer.Serialize(time).Serialize(propertyCount);
    writer.Serialize(duplicateName).Serialize(firstValue);
    writer.Serialize(duplicateName).Serialize(secondValue);
    writer.Serialize(otherName).Serialize(otherValue);

    RSCaptureData restored;
    ASSERT_TRUE(restored.Deserialize(buffer));
    EXPECT_FLOAT_EQ(restored.GetTime(), time);
    EXPECT_EQ(restored.GetProperty("same"), "first");
    EXPECT_EQ(restored.GetProperty("other"), "third");
    EXPECT_EQ(restored.properties_.size(), 2u);
    EXPECT_EQ(restored.GetProperty("missing"), "0");
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DeserializationRejectsTruncatedPropertyName, testing::ext::TestSize.Level1)
{
    std::vector<char> buffer;
    DataWriter writer(buffer);
    float time = 5.0f;
    size_t propertyCount = 1;
    size_t nameLength = 6;
    char prefix[] = { 'n', 'a' };
    writer.Serialize(time).Serialize(propertyCount).Serialize(nameLength);
    writer.Serialize(prefix, sizeof(prefix));

    RSCaptureData restored;
    restored.SetProperty("old", std::string { "value" });
    EXPECT_FALSE(restored.Deserialize(buffer));
    EXPECT_TRUE(restored.Empty());
    EXPECT_FLOAT_EQ(restored.GetTime(), time);
    EXPECT_EQ(restored.GetProperty("old"), "0");
}

HWTEST_F(RSProfilerCaptureDataAdditionalTest, LongAndEmbeddedNullPropertyNamesAndValuesRoundTrip,
    testing::ext::TestSize.Level1)
{
    const std::string longName(256, 'n');
    const std::string longValue(512, 'v');
    const std::string binaryName { 'k', '\0', 'e', 'y' };
    const std::string binaryValue { 'v', '\0', 'a', 'l', '\0', 'u', 'e' };
    RSCaptureData source;
    source.SetProperty(longName, longValue);
    source.SetProperty(binaryName, binaryValue);
    std::vector<char> buffer;
    ASSERT_TRUE(source.Serialize(buffer));

    RSCaptureData restored;
    ASSERT_TRUE(restored.Deserialize(buffer));
    EXPECT_EQ(restored.GetProperty(longName).size(), longValue.size());
    EXPECT_EQ(restored.GetProperty(longName), longValue);
    EXPECT_EQ(restored.GetProperty(binaryName).size(), binaryValue.size());
    EXPECT_EQ(restored.GetProperty(binaryName), binaryValue);
    EXPECT_EQ(restored.properties_.size(), 2u);
}

HWTEST_F(
    RSProfilerCaptureDataAdditionalTest, DeserializingSnapshotReplacesExistingProperties, testing::ext::TestSize.Level1)
{
    RSCaptureData source;
    source.SetTime(8.5f);
    source.SetProperty("shared", std::string { "current" });
    source.SetProperty("new", std::string { "present" });
    std::vector<char> buffer;
    ASSERT_TRUE(source.Serialize(buffer));

    RSCaptureData destination;
    destination.SetTime(99.0f);
    destination.SetProperty("shared", std::string { "stale" });
    destination.SetProperty("removed", std::string { "stale" });
    ASSERT_TRUE(destination.Deserialize(buffer));

    EXPECT_FLOAT_EQ(destination.GetTime(), 8.5f);
    EXPECT_EQ(destination.GetProperty("shared"), "current");
    EXPECT_EQ(destination.GetProperty("new"), "present");
    EXPECT_EQ(destination.GetProperty("removed"), "0");
    EXPECT_EQ(destination.properties_.size(), 2u);
    EXPECT_FALSE(destination.Empty());
}

HWTEST_F(
    RSProfilerCaptureDataTest, EmptyPropertySnapshotPreservesTimeAcrossSerialization, testing::ext::TestSize.Level1)
{
    RSCaptureData source;
    source.SetTime(-0.25f);
    ASSERT_TRUE(source.Empty());
    std::vector<char> buffer;
    ASSERT_TRUE(source.Serialize(buffer));
    ASSERT_FALSE(buffer.empty());

    RSCaptureData restored;
    restored.SetProperty("old", std::string { "value" });
    ASSERT_TRUE(restored.Deserialize(buffer));

    EXPECT_TRUE(restored.Empty());
    EXPECT_FLOAT_EQ(restored.GetTime(), -0.25f);
    EXPECT_EQ(restored.GetProperty("old"), "0");
    EXPECT_EQ(restored.GetProperty("unknown"), "0");
}

} // namespace OHOS::Rosen
