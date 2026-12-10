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

"""Run selected production validation/deletion bodies with controlled GL boundaries.

Fixtures provide native handles and GL/NAPI boundary results, not copies of the
validation algorithms. This is a host regression test, not a GPU/JS integration test.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

from security_regression_test import extract


FIXTURES = r"""
#include <cassert>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <string>
#include <type_traits>
#include <vector>
#include <GLES3/gl31.h>
#include <GLES2/gl2ext.h>
using namespace std;
using napi_env = void*;
using napi_value = void*;
#define LOGD(...) ((void)0)
#define SET_ERROR(error) SetError(error)
GLenum pendingError = GL_NO_ERROR;
int transformDeletes = 0;
const GLubyte* driverVersion = nullptr;
std::string returnedString;
extern "C" GLenum glGetError() { auto error = pendingError; pendingError = GL_NO_ERROR; return error; }
extern "C" void glDeleteTransformFeedbacks(GLsizei count, const GLuint*) { transformDeletes += count; }
extern "C" const GLubyte* glGetString(GLenum) { return driverVersion; }
struct NVal {
    napi_value val_;
    static NVal CreateNull(napi_env) { return {nullptr}; }
    static NVal CreateUTF8String(napi_env, const string& value) {
        returnedString = value; return {&returnedString};
    }
};
struct WebGLRenderingContextBase {
    static constexpr GLenum INVALID_OPERATION = GL_INVALID_OPERATION;
};
struct WebGLBuffer { GLuint name = 1; GLuint GetBufferId() const { return name; } };
struct WebGLRenderbuffer { GLuint name = 1; GLuint GetRenderbuffer() const { return name; } };
struct WebGLTransformFeedback {
    static constexpr GLuint DEFAULT_TRANSFORM_FEEDBACK = 0;
    GLuint name = 1;
    GLuint GetTransformFeedback() const { return name; }
    void SetTransformFeedback(GLuint value) { name = value; }
};
struct WebGLObject {
    template<class T> static T* GetObjectInstance(napi_env, napi_value object) { return static_cast<T*>(object); }
};
struct WebGLRenderingContextBaseImpl {
    WebGLBuffer* buffer = nullptr;
    WebGLRenderbuffer* renderbuffer = nullptr;
    WebGLTransformFeedback* feedback = nullptr;
    GLenum lastError_ = GL_NO_ERROR;
    int deletedObjects = 0;
    void SetError(GLenum error) { lastError_ = error; }
    GLenum GetError_();
    WebGLBuffer* GetValidBuffer(napi_env, napi_value);
    WebGLRenderbuffer* GetValidRenderBuffer(napi_env, napi_value);
    template<class T> T* GetObjectInstance(napi_env, uint64_t name) {
        if constexpr (std::is_same_v<T, WebGLBuffer>) {
            return buffer != nullptr && buffer->name == name ? buffer : nullptr;
        } else if constexpr (std::is_same_v<T, WebGLRenderbuffer>) {
            return renderbuffer != nullptr && renderbuffer->name == name ? renderbuffer : nullptr;
        } else {
            return feedback != nullptr && feedback->name == name ? feedback : nullptr;
        }
    }
    template<class T> void DeleteObject(napi_env, uint64_t) { feedback = nullptr; ++deletedObjects; }
};
struct WebGL2RenderingContextImpl : WebGLRenderingContextBaseImpl {
    /*MAX_WAIT_DECL*/
    GLuint boundTransformFeedback_ = 0;
    napi_value DeleteTransformFeedback(napi_env, napi_value);
    napi_value GetVersionString(napi_env, GLenum, const char*);
};
"""

TESTS = r"""
void TestReusedNames()
{
    WebGLRenderingContextBaseImpl context;
    WebGLBuffer oldBuffer, newBuffer;
    context.buffer = &newBuffer;
    assert(context.GetValidBuffer(nullptr, &oldBuffer) == nullptr);
    assert(context.GetValidBuffer(nullptr, &newBuffer) == &newBuffer);
    assert(context.GetValidBuffer(nullptr, nullptr) == nullptr);
    WebGLRenderbuffer oldRenderbuffer, newRenderbuffer;
    context.renderbuffer = &newRenderbuffer;
    assert(context.GetValidRenderBuffer(nullptr, &oldRenderbuffer) == nullptr);
    assert(context.GetValidRenderBuffer(nullptr, &newRenderbuffer) == &newRenderbuffer);
}
void TestTransformFeedbackErrors()
{
    WebGL2RenderingContextImpl context;
    WebGLTransformFeedback feedback;
    context.feedback = &feedback;
    context.boundTransformFeedback_ = feedback.name;
    pendingError = GL_INVALID_ENUM;
    transformDeletes = 0;
    context.DeleteTransformFeedback(nullptr, &feedback);
    assert(transformDeletes == 1 && context.deletedObjects == 1);
    assert(context.feedback == nullptr && feedback.name == 0 && context.boundTransformFeedback_ == 0);
    assert(context.lastError_ == GL_INVALID_ENUM);
    WebGLTransformFeedback oldFeedback, newFeedback;
    context.feedback = &newFeedback;
    context.DeleteTransformFeedback(nullptr, &oldFeedback);
    assert(transformDeletes == 1 && context.feedback == &newFeedback);
}
void TestTextureEnums()
{
    assert(CheckTextureParameterValue(GL_TEXTURE_MIN_FILTER, GL_LINEAR_MIPMAP_LINEAR) == GL_NO_ERROR);
    assert(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, GL_LINEAR_MIPMAP_LINEAR) == GL_INVALID_ENUM);
    assert(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, float(GL_NEAREST)) == GL_NO_ERROR);
    assert(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, numeric_limits<float>::quiet_NaN()) == GL_INVALID_ENUM);
    assert(CheckTextureParameterValue(GL_TEXTURE_COMPARE_MODE, GL_COMPARE_REF_TO_TEXTURE) == GL_NO_ERROR);
    assert(CheckTextureParameterValue(GL_TEXTURE_COMPARE_MODE, UINT32_MAX) == GL_INVALID_ENUM);
    assert(CheckTextureParameterValue(GL_TEXTURE_COMPARE_FUNC, GL_LESS) == GL_NO_ERROR);
    assert(CheckTextureParameterValue(GL_TEXTURE_COMPARE_FUNC, UINT32_MAX) == GL_INVALID_ENUM);
    assert(CheckTextureParameterValue(GL_TEXTURE_BASE_LEVEL, -1) == GL_INVALID_VALUE);
    assert(CheckTextureParameterValue(GL_TEXTURE_BASE_LEVEL, numeric_limits<float>::quiet_NaN()) == GL_INVALID_VALUE);
    assert(CheckTextureParameterValue(GL_TEXTURE_MAX_LEVEL, numeric_limits<double>::infinity()) == GL_INVALID_VALUE);
    assert(CheckTextureParameterValue(GL_TEXTURE_MAX_LEVEL, numeric_limits<GLint>::max()) == GL_NO_ERROR);
}
void TestStencilAndLineWidth()
{
    GLenum operations[] = {GL_KEEP, GL_ZERO, GL_REPLACE, GL_INCR, GL_DECR, GL_INVERT, GL_INCR_WRAP, GL_DECR_WRAP};
    for (auto operation : operations) assert(IsStencilOperation(operation));
    assert(!IsStencilOperation(UINT32_MAX));
    assert(!IsValidLineWidth(numeric_limits<double>::quiet_NaN()));
    assert(!IsValidLineWidth(0.0) && !IsValidLineWidth(-1.0));
    assert(IsValidLineWidth(1.0) && IsValidLineWidth(numeric_limits<double>::infinity()));
    assert(ToGLLineWidth(1.0) == 1.0f);
    assert(isinf(ToGLLineWidth(numeric_limits<double>::max())));
}
void TestClientWaitBounds()
{
    assert(CheckClientWaitSyncFlags(0) && CheckClientWaitSyncFlags(GL_SYNC_FLUSH_COMMANDS_BIT));
    assert(!CheckClientWaitSyncFlags(int64_t(1) << 32) && !CheckClientWaitSyncFlags(-1));
    assert(CheckClientWaitSyncArguments(0, 0) == GL_NO_ERROR);
    assert(CheckClientWaitSyncArguments(GL_SYNC_FLUSH_COMMANDS_BIT, 0) == GL_NO_ERROR);
    assert(CheckClientWaitSyncArguments(0, 1) == GL_INVALID_OPERATION);
    assert(CheckClientWaitSyncArguments(0, -1) == GL_INVALID_OPERATION);
    assert(CheckClientWaitSyncArguments(0, numeric_limits<GLint64>::max()) == GL_INVALID_OPERATION);
    assert(CheckClientWaitSyncArguments(UINT32_MAX, 0) == GL_INVALID_OPERATION);
}
void TestTextureUnitBounds()
{
    vector<GLuint> bindings;
    GLuint name = 0;
    assert(!GetTextureUnitBinding(bindings, 0, name));
    bindings = {GL_TEXTURE0, GL_TEXTURE1};
    assert(GetTextureUnitBinding(bindings, 0, name) && name == GL_TEXTURE0);
    assert(GetTextureUnitBinding(bindings, 1, name) && name == GL_TEXTURE1);
    assert(!GetTextureUnitBinding(bindings, bindings.size(), name));
    assert(!GetTextureUnitBinding(bindings, UINT32_MAX, name));
}
void TestNullVersion()
{
    WebGL2RenderingContextImpl context;
    driverVersion = nullptr;
    assert(context.GetVersionString(nullptr, GL_VERSION, "WebGL 2.0 (") == nullptr);
    assert(context.lastError_ == GL_INVALID_OPERATION);
    driverVersion = reinterpret_cast<const GLubyte*>("driver");
    assert(context.GetVersionString(nullptr, GL_VERSION, "WebGL 2.0 (") != nullptr);
    assert(returnedString == "WebGL 2.0 (driver)");
}
int main()
{
    TestReusedNames();
    TestTransformFeedbackErrors();
    TestTextureEnums();
    TestStencilAndLineWidth();
    TestClientWaitBounds();
    TestTextureUnitBounds();
    TestNullVersion();
    return 0;
}
"""


def production_bodies(module):
    sources = {
        "src/webgl_rendering_context_base_impl.cpp": [
            "WebGLBuffer* WebGLRenderingContextBaseImpl::GetValidBuffer(",
            "WebGLRenderbuffer* WebGLRenderingContextBaseImpl::GetValidRenderBuffer(",
            "GLenum WebGLRenderingContextBaseImpl::GetError_(",
            "template<class T>\nbool IsTextureParameterEnum(",
            "template<class T>\nGLenum CheckTextureParameterValue(",
        ],
        "src/webgl2_rendering_context_impl.cpp": [
            "napi_value WebGL2RenderingContextImpl::DeleteTransformFeedback(",
            "static GLenum CheckClientWaitSyncArguments(",
        ],
        "src/webgl_rendering_context_base.cpp": [
            "static bool IsStencilOperation(", "static bool IsValidLineWidth(", "static GLfloat ToGLLineWidth(",
        ],
        "src/webgl2_rendering_context_base.cpp": ["static bool CheckClientWaitSyncFlags("],
        "src/webgl2_rendering_context_override.cpp": [
            "static bool GetTextureUnitBinding(",
            "napi_value WebGL2RenderingContextImpl::GetVersionString(",
        ],
    }
    return [extract((module / name).read_text(), marker)
            for name, markers in sources.items() for marker in markers]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default="c++")
    parser.add_argument("--include-dir", action="append", default=[])
    args = parser.parse_args()
    module = Path(__file__).resolve().parents[1]
    header = (module / "include/context/webgl2_rendering_context_impl.h").read_text()
    declaration = re.search(r"static constexpr GLint64 MAX_CLIENT_WAIT_TIMEOUT_NS = [^;]+;", header).group()
    source = "\n\n".join([FIXTURES.replace("/*MAX_WAIT_DECL*/", declaration), *production_bodies(module), TESTS])
    with tempfile.TemporaryDirectory(prefix="webgl-remaining-") as directory:
        harness = Path(directory) / "regression.cpp"
        harness.write_text(source, encoding="utf-8")
        executable = Path(directory) / "regression"
        command = [args.cxx, "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        command += [f"-I{path}" for path in args.include_dir] + [str(harness), "-o", str(executable)]
        subprocess.run(command, check=True)
        environment = os.environ.copy()
        environment["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        environment["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        subprocess.run([str(executable)], check=True, env=environment)
    print("PASS: 7 remaining-alert production-body groups (ASan/UBSan/leak checking)")


if __name__ == "__main__":
    main()
