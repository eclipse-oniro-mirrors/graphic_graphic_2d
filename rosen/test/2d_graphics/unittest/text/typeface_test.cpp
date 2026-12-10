/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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
#include <fcntl.h>
#include <fstream>
#include <sys/mman.h>
#include <unistd.h>

#include "file_ex.h"
#include "gtest/gtest.h"

#include "text/typeface.h"
#include "utils/memory_stream.h"

using namespace testing;
using namespace testing::ext;

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif

namespace {
constexpr int UT_REQUIRED_MEMFD_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

// Create a memfd filled with the given data. When seal is true, apply the full seal set
// required by MakeSealedMemfdMapping (F_SEAL_SEAL | SHRINK | GROW | WRITE).
int CreateMemfdWithData(const char* data, uint32_t size, bool seal)
{
    int fd = memfd_create("typeface_ut", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return -1;
    }
    if (ftruncate(fd, static_cast<off_t>(size)) != 0) {
        close(fd);
        return -1;
    }
    if (size > 0 && data != nullptr && pwrite(fd, data, size, 0) != static_cast<ssize_t>(size)) {
        close(fd);
        return -1;
    }
    if (seal && fcntl(fd, F_ADD_SEALS, UT_REQUIRED_MEMFD_SEALS) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
} // namespace

constexpr uint32_t HB_TAG(char c1, char c2, char c3, char c4)
{
    const uint32_t c1_shift = static_cast<uint32_t>(c1) & 0xFF;
    const uint32_t c2_shift = static_cast<uint32_t>(c2) & 0xFF;
    const uint32_t c3_shift = static_cast<uint32_t>(c3) & 0xFF;
    const uint32_t c4_shift = static_cast<uint32_t>(c4) & 0xFF;
    return (c1_shift << 24) | // 24 is the shift for the first byte
           (c2_shift << 16) | // 16 is the shift for the second byte
           (c3_shift << 8) |  // 8 is the shift for the third byte
           c4_shift;
}

namespace OHOS {
namespace Rosen {
namespace Drawing {
class TypefaceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    inline static std::unique_ptr<char[]> ttfData_;
    inline static size_t ttfLen_;
    std::string familyName_ = { 0x48, 0x61, 0x72, 0x6D, 0x6F, 0x6E, 0x79, 0x4F, 0x53, 0x20, 0x53, 0x61, 0x6E, 0x73 };
};

void TypefaceTest::SetUpTestCase()
{
    // ttf file path
    std::string ttfName = { 0x2F, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6D, 0x2F, 0x66, 0x6F, 0x6E, 0x74, 0x73, 0x2F, 0x48,
        0x61, 0x72, 0x6D, 0x6F, 0x6E, 0x79, 0x4F, 0x53, 0x5F, 0x53, 0x61, 0x6E, 0x73, 0x2E, 0x74, 0x74, 0x66 };
    std::ifstream ttfFile(ttfName, std::ios::in | std::ios::binary);
    ASSERT_TRUE(ttfFile.is_open());
    ttfFile.seekg(0, std::ios::end);
    ttfLen_ = ttfFile.tellg();
    if (ttfLen_ >= INT_MAX) {
        ASSERT_TRUE(false);
    }
    ttfFile.seekg(0, std::ios::beg);
    ttfData_.reset(new char[ttfLen_]);
    ASSERT_NE(ttfData_, nullptr);
    ttfFile.read(ttfData_.get(), ttfLen_);
    ttfFile.close();
}

void TypefaceTest::TearDownTestCase()
{
    ttfData_.reset();
}

/**
 * @tc.name: MakeFromStream001
 * @tc.desc: Test MakeFromStream
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeFromStream001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);
    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetFamilyName(), familyName_);
}

/**
 * @tc.name: MakeFromStream002
 * @tc.desc: Test MakeFromStream
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeFromStream002, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);
    FontArguments args;
    args.SetCollectionIndex(0);
    auto typeface = Typeface::MakeFromStream(std::move(stream), args);
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetFamilyName(), familyName_);
    auto typeface2 = Typeface::MakeFromStream(nullptr, args);
    ASSERT_EQ(typeface2, nullptr);
}

/**
 * @tc.name: MakeFromName001
 * @tc.desc: Test MakeFromName
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeFromName001, TestSize.Level1)
{
    FontStyle style;
    std::string familyName = "Arial";
    std::string resultFamilyName = { 0x0048, 0x0061, 0x0072, 0x006D, 0x006F, 0x006E, 0x0079, 0x004F, 0x0053, 0x002D,
        0x0053, 0x0061, 0x006E, 0x0073 };
    auto typeface = Typeface::MakeFromName(familyName.c_str(), style);
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetFamilyName(), resultFamilyName);
}

/**
 * @tc.name: MakeClone001
 * @tc.desc: Test MakeClone
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeClone001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    FontArguments arg;
    auto clonedTypeface = typeface->MakeClone(arg);
    ASSERT_NE(clonedTypeface, nullptr);
    EXPECT_EQ(clonedTypeface->GetHash(), typeface->GetHash());
}

/**
 * @tc.name: GetTableSize001
 * @tc.desc: Test GetTableSize
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, GetTableSize001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    // 'cmap' table size is 2516
    EXPECT_EQ(typeface->GetTableSize(HB_TAG('c', 'm', 'a', 'p')), 2516);
}

/**
 * @tc.name: Serialize001
 * @tc.desc: Test Serialize
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, Serialize001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    auto serialized = typeface->Serialize();
    ASSERT_NE(serialized, nullptr);
    EXPECT_EQ(serialized->GetSize(), typeface->GetSize());
}

/**
 * @tc.name: Deserialize001
 * @tc.desc: Test Deserialize
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, Deserialize001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    auto serialized = typeface->Serialize();
    ASSERT_NE(serialized, nullptr);
    auto deserialized = Typeface::Deserialize(serialized->GetData(), serialized->GetSize());
    ASSERT_NE(deserialized, nullptr);
    EXPECT_EQ(deserialized->GetFamilyName(), familyName_);
}

/**
 * @tc.name: SetHash001
 * @tc.desc: Test Set Hash
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, SetHash001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    uint32_t hash = 1;
    typeface->SetHash(hash);
}

/**
 * @tc.name: NullTests001
 * @tc.desc: Test nullptr
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, NullTests001, TestSize.Level1)
{
    auto typeface = std::make_shared<Typeface>(nullptr);
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetFamilyName(), "");
    EXPECT_EQ(typeface->GetTableSize(0), 0);
    EXPECT_EQ(typeface->GetTableData(0, 0, 0, nullptr), 0);
    EXPECT_EQ(typeface->GetBold(), false);
    EXPECT_EQ(typeface->GetItalic(), false);
    EXPECT_EQ(typeface->GetUniqueID(), 0);
    EXPECT_EQ(typeface->Serialize(), nullptr);
    char data[10] = { 0 };
    EXPECT_EQ(Typeface::Deserialize(data, 10), nullptr);
    EXPECT_EQ(typeface->GetFontStyle(), FontStyle());
    EXPECT_EQ(typeface->GetUnitsPerEm(), 0);
    EXPECT_EQ(typeface->IsCustomTypeface(), false);
    typeface->SetIsCustomTypeface(false);
    EXPECT_EQ(typeface->IsThemeTypeface(), false);
    typeface->SetIsThemeTypeface(false);
    EXPECT_EQ(typeface->GetHash(), 0);
    uint32_t hash = 1;
    typeface->SetHash(hash);
    EXPECT_EQ(typeface->GetSize(), 0);
    FontArguments arg;
    EXPECT_EQ(typeface->MakeClone(arg), nullptr);
}

/**
 * @tc.name: GetVariationDesignPosition001
 * @tc.desc: Test GetVariationDesignPosition
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, GetVariationDesignPosition001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);

    uint32_t axis = 10;
    float coValue = 10;
    int coordinateCount = 2;
    FontArguments::VariationPosition::Coordinate coordinates[] = {
        {axis, coValue},
        {axis, coValue}
    };
    int result = typeface->GetVariationDesignPosition(coordinates, coordinateCount);
    EXPECT_EQ(result, 1);
}

/**
 * @tc.name: MakeFromAshmemTest001
 * @tc.desc: Test MakeFromAshmem
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeFromAshmemTest001, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(std::move(stream), 0);
    ASSERT_NE(typeface, nullptr);
}

/**
 * @tc.name: MakeFromAshmemTest002
 * @tc.desc: Test MakeFromAshmem
 * @tc.type: FUNC
 * @tc.require:I91EDT
 */
HWTEST_F(TypefaceTest, MakeFromAshmemTest002, TestSize.Level1)
{
    std::vector<char> content;
    LoadBufferFromFile("/system/fonts/Roboto-Regular.ttf", content);
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(reinterpret_cast<const uint8_t*>(content.data()), content.size(), 0, "test");
    ASSERT_NE(typeface, nullptr);
    pid_t pid = getpid();
    uint64_t uniqueID = (static_cast<uint64_t>(pid) << 32 | static_cast<uint64_t>(typeface->GetHash()));
    Drawing::SharedTypeface sharedTypeface(uniqueID, typeface);
    sharedTypeface.hasFontArgs_ = true;
    sharedTypeface.coords_ = { {2003265652, 100.0}, {2003072104, 62.5} };

    std::shared_ptr<Drawing::Typeface> newTypeface = Drawing::Typeface::MakeFromAshmem(sharedTypeface);
    ASSERT_NE(newTypeface, nullptr);
    EXPECT_NE(newTypeface, typeface);

    int coordsCount = newTypeface->GetVariationDesignPosition(nullptr, 0);
    EXPECT_EQ(coordsCount, 2);

    std::vector<FontArguments::VariationPosition::Coordinate> coords(coordsCount);
    newTypeface->GetVariationDesignPosition(coords.data(), coordsCount);
    EXPECT_EQ(sharedTypeface.coords_[0].axis, coords[0].axis);
    EXPECT_EQ(sharedTypeface.coords_[0].value, coords[0].value);
    EXPECT_EQ(sharedTypeface.coords_[1].axis, coords[1].axis);
    EXPECT_EQ(sharedTypeface.coords_[1].value, coords[1].value);
}

/**
 * @tc.name: MakeFromAshmemTest003
 * @tc.desc: Test MakeFromAshmem
 * @tc.type: FUNC
 * @tc.require:22161
 */
HWTEST_F(TypefaceTest, MakeFromAshmemTest003, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);
    FontArguments args;
    args.SetCollectionIndex(0);
    std::shared_ptr<Drawing::Typeface> typeface =
        Drawing::Typeface::MakeFromAshmem(std::move(stream), args);
    ASSERT_NE(typeface, nullptr);
}

/**
 * @tc.name: CalculateFontArgsHashTest
 * @tc.desc: Test CalculateFontArgsHash
 * @tc.type: FUNC
 * @tc.require:22161
 */
HWTEST_F(TypefaceTest, CalculateFontArgsHashTest, TestSize.Level1)
{
    auto stream = std::make_unique<MemoryStream>(ttfData_.get(), ttfLen_);
    ASSERT_NE(stream, nullptr);

    auto typeface = Typeface::MakeFromStream(std::move(stream));
    ASSERT_NE(typeface, nullptr);
    FontArguments::VariationPosition variationPos;
    uint32_t argHash = Drawing::Typeface::CalculateFontArgsHash(variationPos);
    EXPECT_EQ(argHash, 0);
    std::vector<FontArguments::VariationPosition::Coordinate> coordinates = { {2003265652, 100.0}, {2003072104, 62.5} };
    variationPos.coordinateCount = coordinates.size();
    argHash = Drawing::Typeface::CalculateFontArgsHash(variationPos);
    EXPECT_EQ(argHash, 0);
    variationPos.coordinates = coordinates.data();
    argHash = Drawing::Typeface::CalculateFontArgsHash(variationPos);
    EXPECT_NE(argHash, 0);
}

/**
 * @tc.name: AssembleFullHashTest
 * @tc.desc: Test AssembleFullHash
 * @tc.type: FUNC
 * @tc.require:22161
 */
HWTEST_F(TypefaceTest, AssembleFullHashTest, TestSize.Level1)
{
    auto typeface = Drawing::Typeface::MakeDefault();
    ASSERT_NE(typeface, nullptr);
    uint64_t fullHash = Drawing::Typeface::AssembleFullHash(0, typeface->GetHash());
    EXPECT_EQ(fullHash, static_cast<uint64_t>(typeface->GetHash()));
    typeface->SetFullHash(fullHash);
    EXPECT_EQ(fullHash, typeface->GetFullHash());
}

/**
 * @tc.name: MakeFromAshmemFdTest001
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with a valid sealed memfd and hash == 0,
 *           verify the typeface is created and the hash is computed automatically.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest001, TestSize.Level1)
{
    uint32_t size = static_cast<uint32_t>(ttfLen_);
    int fd = CreateMemfdWithData(ttfData_.get(), size, true);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, size, 0, 0);
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetFamilyName(), familyName_);
    EXPECT_EQ(typeface->GetSize(), size);
    EXPECT_EQ(typeface->GetFd(), fd);
    EXPECT_NE(typeface->GetHash(), 0u);
    EXPECT_EQ(typeface->GetIndex(), 0u);
    // The fd ownership is transferred to the mapping (pm->srcFd) and closed on typeface release.
}

/**
 * @tc.name: MakeFromAshmemFdTest002
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with a non-zero hash, verify the supplied
 *           hash is kept instead of being recomputed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest002, TestSize.Level1)
{
    uint32_t size = static_cast<uint32_t>(ttfLen_);
    constexpr uint32_t expectedHash = 0x5A5A1234;
    int fd = CreateMemfdWithData(ttfData_.get(), size, true);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, size, expectedHash, 0);
    ASSERT_NE(typeface, nullptr);
    EXPECT_EQ(typeface->GetHash(), expectedHash);
    EXPECT_EQ(typeface->GetFd(), fd);
    EXPECT_EQ(typeface->GetSize(), size);
}

/**
 * @tc.name: MakeFromAshmemFdTest003
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with an invalid fd (-1), verify nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest003, TestSize.Level1)
{
    auto typeface = Drawing::Typeface::MakeFromAshmem(-1, static_cast<uint32_t>(ttfLen_), 0, 0);
    EXPECT_EQ(typeface, nullptr);
}

/**
 * @tc.name: MakeFromAshmemFdTest004
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with size == 0, verify nullptr and that the
 *           caller still owns the fd (it is not closed by the function).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest004, TestSize.Level1)
{
    int fd = CreateMemfdWithData(nullptr, 0, true);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, 0, 0, 0);
    EXPECT_EQ(typeface, nullptr);
    // MakeSealedMemfdMapping returns before taking ownership, so the caller closes the fd.
    EXPECT_EQ(close(fd), 0);
}

/**
 * @tc.name: MakeFromAshmemFdTest005
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with a memfd that is not fully sealed,
 *           verify nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest005, TestSize.Level1)
{
    uint32_t size = static_cast<uint32_t>(ttfLen_);
    int fd = CreateMemfdWithData(ttfData_.get(), size, false);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, size, 0, 0);
    EXPECT_EQ(typeface, nullptr);
    EXPECT_EQ(close(fd), 0);
}

/**
 * @tc.name: MakeFromAshmemFdTest006
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with a declared size larger than the sealed
 *           memfd size, verify nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest006, TestSize.Level1)
{
    uint32_t size = static_cast<uint32_t>(ttfLen_);
    int fd = CreateMemfdWithData(ttfData_.get(), size, true);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, size + 1, 0, 0);
    EXPECT_EQ(typeface, nullptr);
    EXPECT_EQ(close(fd), 0);
}

/**
 * @tc.name: MakeFromAshmemFdTest007
 * @tc.desc: Test MakeFromAshmem(fd, size, hash, index) with a valid sealed memfd whose payload is
 *           not parsable font data, verify nullptr (the MakeFromStream failure branch).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TypefaceTest, MakeFromAshmemFdTest007, TestSize.Level1)
{
    const char garbage[] = "this is definitely not a font file payload";
    uint32_t size = sizeof(garbage);
    int fd = CreateMemfdWithData(garbage, size, true);
    ASSERT_GE(fd, 0);
    auto typeface = Drawing::Typeface::MakeFromAshmem(fd, size, 0, 0);
    // MakeFromStream fails to parse the payload, so the stream is destroyed and the mapping
    // release proc closes pm->srcFd; the caller must not close the fd again here.
    EXPECT_EQ(typeface, nullptr);
}
} // namespace Drawing
} // namespace Rosen
} // namespace OHOS
