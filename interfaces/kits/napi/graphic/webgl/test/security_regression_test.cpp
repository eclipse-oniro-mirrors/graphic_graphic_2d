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

#include <cstdio>
#include <cstdlib>
#include <exception>

#include "security_test_support.h"

namespace {
using namespace WebGLSecurityTest;
const char* const FIXTURES = R"TEST(
#include <algorithm>
#include <cstdint>
#include <string>
#include <GLES3/gl31.h>
#include <GLES2/gl2ext.h>
using namespace std;
template<class... Args> constexpr void IgnoreLog(Args&&...) {}
struct TexImageArg {
    GLenum target = GL_TEXTURE_2D;
    GLint width = 2, height = 2, depth = 1;
    GLenum type = GL_UNSIGNED_BYTE, format = GL_RGB, internalFormat = 0;
};
struct WebGLRenderingContextBase {
    static constexpr GLenum NO_ERROR = GL_NO_ERROR;
    static constexpr GLenum INVALID_ENUM = GL_INVALID_ENUM;
    static constexpr GLenum INVALID_VALUE = GL_INVALID_VALUE;
    static constexpr GLenum INVALID_OPERATION = GL_INVALID_OPERATION;
};
struct WebGLImageSource {
    size_t bytes;
    constexpr size_t GetImageSourceByteLength() const { return bytes; }
};
enum BoundBufferType { PIXEL_UNPACK_BUFFER };
struct WebGLRenderingContextBaseImpl {
    GLuint boundBufferIds_[1] {};
    GLint unpackRowLength_ = 0, unpackImageHeight_ = 0;
    GLint unpackSkipPixels_ = 0, unpackSkipRows_ = 0, unpackSkipImages_ = 0;
    GLint unpackAlignment_ = 4;
    constexpr uint32_t GetFormatComponentCount(GLenum);
    constexpr GLenum CheckImageSourceUnpackData(const TexImageArg&, const WebGLImageSource&, bool);
    constexpr GLenum CheckCompressedTexData(const TexImageArg&, size_t);
};
struct WebGLProgram {
    uint32_t attachedShader_[2] {};
    constexpr bool AttachShader(uint32_t, uint32_t);
    constexpr bool DetachShader(uint32_t, uint32_t);
};
)TEST";

const char* const UPLOAD_TESTS = R"TEST(
constexpr GLenum Upload(size_t bytes, bool tight = false, GLenum type = GL_UNSIGNED_BYTE)
{
    WebGLRenderingContextBaseImpl impl;
    TexImageArg arg;
    arg.type = type;
    return impl.CheckImageSourceUnpackData(arg, WebGLImageSource {bytes}, tight);
}

constexpr GLenum StridedUpload(size_t bytes, bool is3D)
{
    WebGLRenderingContextBaseImpl impl;
    impl.unpackRowLength_ = 4;
    impl.unpackImageHeight_ = 4;
    impl.unpackSkipPixels_ = 1;
    impl.unpackSkipRows_ = 1;
    impl.unpackSkipImages_ = is3D ? 1 : 0;
    TexImageArg arg;
    arg.format = GL_RGBA;
    arg.target = is3D ? GL_TEXTURE_3D : GL_TEXTURE_2D;
    arg.depth = is3D ? 2 : 1;
    return impl.CheckImageSourceUnpackData(arg, WebGLImageSource {bytes}, false);
}

constexpr bool InvalidUpload()
{
    WebGLRenderingContextBaseImpl impl;
    TexImageArg arg;
    arg.width = -1;
    if (impl.CheckImageSourceUnpackData(arg, {SIZE_MAX}, false) != GL_INVALID_VALUE) return false;
    arg.width = 2;
    impl.boundBufferIds_[PIXEL_UNPACK_BUFFER] = 1;
    if (impl.CheckImageSourceUnpackData(arg, {14}, false) != GL_INVALID_OPERATION) return false;
    impl.boundBufferIds_[PIXEL_UNPACK_BUFFER] = 0;
    arg.width = arg.height = arg.depth = INT32_MAX;
    arg.target = GL_TEXTURE_3D;
    arg.format = GL_RGBA;
    arg.type = GL_FLOAT;
    return impl.CheckImageSourceUnpackData(arg, {SIZE_MAX}, false) == GL_INVALID_OPERATION;
}

void TestUploads()
{
    Check(Upload(12) == GL_INVALID_OPERATION, "RGB row padding must be included");
    Check(Upload(13) == GL_INVALID_OPERATION, "one-byte-short buffer must fail");
    Check(Upload(14) == GL_NO_ERROR, "exact padded buffer must pass");
    Check(Upload(12, true) == GL_NO_ERROR, "tight image upload must remain supported");
    Check(Upload(24, false, GL_HALF_FLOAT_OES) == GL_NO_ERROR, "WebGL1 half float must pass");
    Check(StridedUpload(43, false) == GL_INVALID_OPERATION, "2D skips must count");
    Check(StridedUpload(44, false) == GL_NO_ERROR, "exact 2D strided range must pass");
    Check(StridedUpload(171, true) == GL_INVALID_OPERATION, "3D image skips must count");
    Check(StridedUpload(172, true) == GL_NO_ERROR, "exact 3D strided range must pass");
    Check(InvalidUpload(), "negative sizes, PBO confusion and overflow must fail");
}
)TEST";

const char* const STATE_TESTS = R"TEST(
constexpr bool ShaderState()
{
    WebGLProgram program;
    if (!program.AttachShader(1, 9) || program.attachedShader_[1] != 9) return false;
    if (program.AttachShader(1, 10)) return false;
    if (!program.DetachShader(1, 9) || program.attachedShader_[1] != 0) return false;
    if (!program.AttachShader(0, 7) || program.attachedShader_[0] != 7) return false;
    return !program.AttachShader(2, 11) && !program.DetachShader(2, 11);
}

constexpr bool CompressedErrors()
{
    WebGLRenderingContextBaseImpl impl;
    TexImageArg arg;
    arg.target = GL_TEXTURE_3D;
    arg.format = GL_COMPRESSED_RGBA_S3TC_DXT5_EXT;
    arg.width = arg.height = arg.depth = INT32_MAX;
    if (impl.CheckCompressedTexData(arg, 0) != GL_INVALID_VALUE) return false;
    arg.width = arg.height = 4;
    arg.depth = -1;
    if (impl.CheckCompressedTexData(arg, 0) != GL_INVALID_VALUE) return false;
    arg.depth = 1;
    return impl.CheckCompressedTexData(arg, 16) == GL_NO_ERROR;
}

void TestState()
{
    Check(ShaderState(), "fragment-first attachment and bounds must work");
    Check(GetContextAttr("alpha", "alpha", 4) == "false", "short attributes must not throw");
    Check(GetContextAttr("\"alpha\":true", "alpha", 4) == "true");
    Check(GetContextAttr("\"premultipliedAlpha\":true", "premultipliedAlpha", 4) == "true");
    Check(GetContextAttr("\"preserveDrawingBuffer\":true", "preserveDrawingBuffer", 4) == "true");
    Check(GetContextAttr("\"powerPreference\":\"high-performance\"", "powerPreference", 16)
    == "high-performance");
    Check(CompressedErrors(), "compressed size failures must carry an error");
}
)TEST";

const char* const RUNTIME_CHECKS = R"TEST(
#include <cstdio>
#include <cstdlib>
void Check(bool condition, const char* message = "production-helper regression failed")
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}
)TEST";

std::string HelperBodies(const std::filesystem::path& module)
{
    auto draw = Read(module / "src/webgl_rendering_context_draw.cpp");
    std::string result;
    const char* const structures[] = { "CompressedBlockFormat", "CompressedPvrtcFormat", "PixelUnpackLayout",
        "PixelUnpackState" };
    for (const auto* name : structures) {
        result += Extract(draw, "struct " + std::string(name)) + ";\n";
    }
    const char* const functions[] = { "bool CheckedAdd(", "bool CheckedMultiply(", "bool GetPixelBytes(",
        "bool ComputeBlockBytes(", "bool ComputePvrtcBytes(", "bool ComputeCompressedSliceBytes(",
        "bool ComputeCompressedBytesRequired(", "GLenum BuildPixelUnpackLayout(", "bool ComputePixelUnpackSkipBytes(",
        "bool AddPixelUnpackDataBytes(", "GLenum WebGLRenderingContextBaseImpl::CheckImageSourceUnpackData(",
        "GLenum WebGLRenderingContextBaseImpl::CheckCompressedTexData(" };
    for (const auto* marker : functions) {
        result += "constexpr " + Extract(draw, marker) + "\n";
    }
    auto base = Read(module / "src/webgl_rendering_context_base_impl.cpp");
    auto count = Extract(base, "uint32_t WebGLRenderingContextBaseImpl::GetFormatComponentCount(");
    Replace(count, "static constexpr", "constexpr");
    return "constexpr " + count + "\n" + result;
}

std::string StateBodies(const std::filesystem::path& module)
{
    auto program = Read(module / "src/webgl_program.cpp");
    std::string result;
    for (const auto* name : { "AttachShader", "DetachShader" }) {
        result += "constexpr " + Extract(program, "bool WebGLProgram::" + std::string(name) + "(") + "\n";
    }
    auto basic = Read(module / "src/webgl_rendering_context_basic_base.cpp");
    auto attr = Extract(basic, "string WebGLRenderingContextBasicBase::GetContextAttr(");
    Replace(attr, "WebGLRenderingContextBasicBase::", "");
    return result + "constexpr " + attr + "\n";
}
} // namespace

int main(int argc, char** argv)
{
    constexpr int minArguments = 3;
    if (argc < minArguments) {
        std::fprintf(stderr, "Usage: %s <webgl-module-directory> <c++-compiler> [include-directory ...]\n", argv[0]);
        return EXIT_FAILURE;
    }
    try {
        std::filesystem::path module(argv[1]);
        std::string source =
            std::string(FIXTURES) + HelperBodies(module) + StateBodies(module) + UPLOAD_TESTS + STATE_TESTS;
        Replace(source, "LOGD(", "IgnoreLog(");
        source += "int main() { TestUploads(); TestState(); return 0; }\n";
        int result = RunHarness(std::string(RUNTIME_CHECKS) + source, argc, argv);
        if (result == EXIT_SUCCESS) {
            std::puts("PASS: 17 production-helper assertions (ASan/UBSan/leak checking)");
        }
        return result;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return EXIT_FAILURE;
    }
}
