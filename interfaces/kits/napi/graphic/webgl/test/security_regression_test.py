#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Check production helper bodies by constant evaluation or host execution.

Only dependency fixtures and test inputs are supplied here. Function bodies are
read from the current checkout, never reimplemented. constexpr/storage qualifiers
are adapted only in the temporary harness. This does not execute a GL driver,
NAPI, or the device application and is not a replacement for product tests.
"""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


FIXTURES = r"""
#include <algorithm>
#include <cstdint>
#include <string>
#include <GLES3/gl31.h>
#include <GLES2/gl2ext.h>
using namespace std;
#define LOGD(...) ((void)0)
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
"""

UPLOAD_TESTS = r"""
constexpr GLenum Upload(size_t bytes, bool tight = false, GLenum type = GL_UNSIGNED_BYTE)
{
    WebGLRenderingContextBaseImpl impl;
    TexImageArg arg;
    arg.type = type;
    return impl.CheckImageSourceUnpackData(arg, WebGLImageSource {bytes}, tight);
}
static_assert(Upload(12) == GL_INVALID_OPERATION, "RGB row padding must be included");
static_assert(Upload(13) == GL_INVALID_OPERATION, "one-byte-short buffer must fail");
static_assert(Upload(14) == GL_NO_ERROR, "exact padded buffer must pass");
static_assert(Upload(12, true) == GL_NO_ERROR, "tight image upload must remain supported");
static_assert(Upload(24, false, GL_HALF_FLOAT_OES) == GL_NO_ERROR, "WebGL1 half float must pass");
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
static_assert(StridedUpload(43, false) == GL_INVALID_OPERATION, "2D skips must count");
static_assert(StridedUpload(44, false) == GL_NO_ERROR, "exact 2D strided range must pass");
static_assert(StridedUpload(171, true) == GL_INVALID_OPERATION, "3D image skips must count");
static_assert(StridedUpload(172, true) == GL_NO_ERROR, "exact 3D strided range must pass");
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
static_assert(InvalidUpload(), "negative sizes, PBO confusion and overflow must fail");
"""

STATE_TESTS = r"""
constexpr bool ShaderState()
{
    WebGLProgram program;
    if (!program.AttachShader(1, 9) || program.attachedShader_[1] != 9) return false;
    if (program.AttachShader(1, 10)) return false;
    if (!program.DetachShader(1, 9) || program.attachedShader_[1] != 0) return false;
    if (!program.AttachShader(0, 7) || program.attachedShader_[0] != 7) return false;
    return !program.AttachShader(2, 11) && !program.DetachShader(2, 11);
}
static_assert(ShaderState(), "fragment-first attachment and bounds must work");
static_assert(GetContextAttr("alpha", "alpha", 4) == "false", "short attributes must not throw");
static_assert(GetContextAttr("\"alpha\":true", "alpha", 4) == "true");
static_assert(GetContextAttr("\"premultipliedAlpha\":true", "premultipliedAlpha", 4) == "true");
static_assert(GetContextAttr("\"preserveDrawingBuffer\":true", "preserveDrawingBuffer", 4) == "true");
static_assert(GetContextAttr("\"powerPreference\":\"high-performance\"", "powerPreference", 16)
    == "high-performance");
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
static_assert(CompressedErrors(), "compressed size failures must carry an error");
"""

RUNTIME_CHECKS = r"""
#include <cstdio>
#include <cstdlib>
#define TEST_NAME_IMPL(n) runtime_check_##n
#define TEST_NAME(n) TEST_NAME_IMPL(n)
#define RUNTIME_CHECK(condition, ...) \
    static bool TEST_NAME(__COUNTER__) = [] { \
        if (!(condition)) { \
            std::fprintf(stderr, "failed: %s\n", #condition); \
            std::abort(); \
        } \
        return true; \
    }()
int main() { return 0; }
"""


def extract(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 0
    for end in range(opening, len(source)):
        depth += (source[end] == "{") - (source[end] == "}")
        if depth == 0:
            return source[start:end + 1]
    raise ValueError(f"Unclosed declaration: {marker}")


def helper_bodies(module):
    draw = (module / "src/webgl_rendering_context_draw.cpp").read_text()
    structs = ["CompressedBlockFormat", "CompressedPvrtcFormat", "PixelUnpackLayout", "PixelUnpackState"]
    result = [extract(draw, f"struct {name}") + ";" for name in structs]
    functions = [
        "bool CheckedAdd(", "bool CheckedMultiply(", "bool GetPixelBytes(",
        "bool ComputeBlockBytes(", "bool ComputePvrtcBytes(",
        "bool ComputeCompressedSliceBytes(", "bool ComputeCompressedBytesRequired(",
        "GLenum BuildPixelUnpackLayout(", "bool ComputePixelUnpackSkipBytes(",
        "bool AddPixelUnpackDataBytes(",
        "GLenum WebGLRenderingContextBaseImpl::CheckImageSourceUnpackData(",
        "GLenum WebGLRenderingContextBaseImpl::CheckCompressedTexData(",
    ]
    result += ["constexpr " + extract(draw, marker) for marker in functions]
    base = (module / "src/webgl_rendering_context_base_impl.cpp").read_text()
    count = extract(base, "uint32_t WebGLRenderingContextBaseImpl::GetFormatComponentCount(")
    result.insert(0, "constexpr " + count.replace("static constexpr", "constexpr"))
    return result


def state_bodies(module):
    program = (module / "src/webgl_program.cpp").read_text()
    result = ["constexpr " + extract(program, f"bool WebGLProgram::{name}(")
              for name in ("AttachShader", "DetachShader")]
    basic = (module / "src/webgl_rendering_context_basic_base.cpp").read_text()
    attr = extract(basic, "string WebGLRenderingContextBasicBase::GetContextAttr(")
    result.append("constexpr " + attr.replace("WebGLRenderingContextBasicBase::", ""))
    return result


def run_harness(args, harness, executable):
    if args.run_native:
        command = [args.clang, "-std=c++20", "-g", "-O1", "-fsanitize=address,undefined",
                   "-fno-omit-frame-pointer", f"--sysroot={args.sysroot}"]
        command += [f"-I{path}" for path in args.include_dir]
        command += [str(harness), "-o", str(executable)]
    else:
        command = [args.clang, f"--target={args.target}", f"--sysroot={args.sysroot}",
                   "-std=c++20", "-fsyntax-only", str(harness)]
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode == 0 and args.run_native:
        environment = os.environ.copy()
        environment["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        environment["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        result = subprocess.run([str(executable)], check=False, capture_output=True,
                                text=True, env=environment)
    if result.returncode:
        print(result.stderr)
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--sysroot", required=True)
    parser.add_argument("--target", default="aarch64-linux-ohos")
    parser.add_argument("--run-native", action="store_true",
                        help="Run assertions on the host with ASan, UBSan and leak checking")
    parser.add_argument("--include-dir", action="append", default=[])
    args = parser.parse_args()
    module = Path(__file__).resolve().parents[1]
    parts = [FIXTURES, *helper_bodies(module), *state_bodies(module), UPLOAD_TESTS, STATE_TESTS]
    source = "\n\n".join(parts)
    if args.run_native:
        source = RUNTIME_CHECKS + source.replace("static_assert(", "RUNTIME_CHECK(")
    with tempfile.TemporaryDirectory(prefix="webgl-security-") as directory:
        harness = Path(directory) / "regression.cpp"
        harness.write_text(source, encoding="utf-8")
        result = run_harness(args, harness, Path(directory) / "regression")
        if result:
            return result
    assertions = (UPLOAD_TESTS + STATE_TESTS).count("static_assert(")
    mode = "native ASan/UBSan/leak checking" if args.run_native else args.target
    print(f"PASS: {assertions} production-helper regression assertions ({mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
