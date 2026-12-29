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
#include <initializer_list>
#include <stdexcept>

#include "security_test_support.h"

namespace {
using namespace WebGLSecurityTest;
const char* const FIXTURES = R"TEST(
#include <cstdio>
#include <cstdlib>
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
template<class... Args> void IgnoreLog(Args&&...) {}
void Check(bool condition)
{
    if (!condition) {
        std::fputs("WebGL boundary regression failed\n", stderr);
        std::abort();
    }
}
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
)TEST";

const char* const TESTS = R"TEST(
void TestReusedNames()
{
    WebGLRenderingContextBaseImpl context;
    WebGLBuffer oldBuffer, newBuffer;
    context.buffer = &newBuffer;
    Check(context.GetValidBuffer(nullptr, &oldBuffer) == nullptr);
    Check(context.GetValidBuffer(nullptr, &newBuffer) == &newBuffer);
    Check(context.GetValidBuffer(nullptr, nullptr) == nullptr);
    WebGLRenderbuffer oldRenderbuffer, newRenderbuffer;
    context.renderbuffer = &newRenderbuffer;
    Check(context.GetValidRenderBuffer(nullptr, &oldRenderbuffer) == nullptr);
    Check(context.GetValidRenderBuffer(nullptr, &newRenderbuffer) == &newRenderbuffer);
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
    Check(transformDeletes == 1 && context.deletedObjects == 1);
    Check(context.feedback == nullptr && feedback.name == 0 && context.boundTransformFeedback_ == 0);
    Check(context.lastError_ == GL_INVALID_ENUM);
    WebGLTransformFeedback oldFeedback, newFeedback;
    context.feedback = &newFeedback;
    context.DeleteTransformFeedback(nullptr, &oldFeedback);
    Check(transformDeletes == 1 && context.feedback == &newFeedback);
}
void TestTextureEnums()
{
    Check(CheckTextureParameterValue(GL_TEXTURE_MIN_FILTER, GL_LINEAR_MIPMAP_LINEAR) == GL_NO_ERROR);
    Check(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, GL_LINEAR_MIPMAP_LINEAR) == GL_INVALID_ENUM);
    Check(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, float(GL_NEAREST)) == GL_NO_ERROR);
    Check(CheckTextureParameterValue(GL_TEXTURE_MAG_FILTER, numeric_limits<float>::quiet_NaN()) == GL_INVALID_ENUM);
    Check(CheckTextureParameterValue(GL_TEXTURE_COMPARE_MODE, GL_COMPARE_REF_TO_TEXTURE) == GL_NO_ERROR);
    Check(CheckTextureParameterValue(GL_TEXTURE_COMPARE_MODE, UINT32_MAX) == GL_INVALID_ENUM);
    Check(CheckTextureParameterValue(GL_TEXTURE_COMPARE_FUNC, GL_LESS) == GL_NO_ERROR);
    Check(CheckTextureParameterValue(GL_TEXTURE_COMPARE_FUNC, UINT32_MAX) == GL_INVALID_ENUM);
    Check(CheckTextureParameterValue(GL_TEXTURE_BASE_LEVEL, -1) == GL_INVALID_VALUE);
    Check(CheckTextureParameterValue(GL_TEXTURE_BASE_LEVEL, numeric_limits<float>::quiet_NaN()) == GL_INVALID_VALUE);
    Check(CheckTextureParameterValue(GL_TEXTURE_MAX_LEVEL, numeric_limits<double>::infinity()) == GL_INVALID_VALUE);
    Check(CheckTextureParameterValue(GL_TEXTURE_MAX_LEVEL, numeric_limits<GLint>::max()) == GL_NO_ERROR);
}
void TestStencilAndLineWidth()
{
    GLenum operations[] = {GL_KEEP, GL_ZERO, GL_REPLACE, GL_INCR, GL_DECR, GL_INVERT, GL_INCR_WRAP, GL_DECR_WRAP};
    for (auto operation : operations) Check(IsStencilOperation(operation));
    Check(!IsStencilOperation(UINT32_MAX));
    Check(!IsValidLineWidth(numeric_limits<double>::quiet_NaN()));
    Check(!IsValidLineWidth(0.0) && !IsValidLineWidth(-1.0));
    Check(IsValidLineWidth(1.0) && IsValidLineWidth(numeric_limits<double>::infinity()));
    Check(ToGLLineWidth(1.0) == 1.0f);
    Check(isinf(ToGLLineWidth(numeric_limits<double>::max())));
}
void TestClientWaitBounds()
{
    Check(CheckClientWaitSyncFlags(0) && CheckClientWaitSyncFlags(GL_SYNC_FLUSH_COMMANDS_BIT));
    Check(!CheckClientWaitSyncFlags(int64_t(1) << 32) && !CheckClientWaitSyncFlags(-1));
    Check(CheckClientWaitSyncArguments(0, 0) == GL_NO_ERROR);
    Check(CheckClientWaitSyncArguments(GL_SYNC_FLUSH_COMMANDS_BIT, 0) == GL_NO_ERROR);
    Check(CheckClientWaitSyncArguments(0, 1) == GL_INVALID_OPERATION);
    Check(CheckClientWaitSyncArguments(0, -1) == GL_INVALID_OPERATION);
    Check(CheckClientWaitSyncArguments(0, numeric_limits<GLint64>::max()) == GL_INVALID_OPERATION);
    Check(CheckClientWaitSyncArguments(UINT32_MAX, 0) == GL_INVALID_OPERATION);
}
void TestTextureUnitBounds()
{
    vector<GLuint> bindings;
    GLuint name = 0;
    Check(!GetTextureUnitBinding(bindings, 0, name));
    bindings = {GL_TEXTURE0, GL_TEXTURE1};
    Check(GetTextureUnitBinding(bindings, 0, name) && name == GL_TEXTURE0);
    Check(GetTextureUnitBinding(bindings, 1, name) && name == GL_TEXTURE1);
    Check(!GetTextureUnitBinding(bindings, bindings.size(), name));
    Check(!GetTextureUnitBinding(bindings, UINT32_MAX, name));
}
void TestNullVersion()
{
    WebGL2RenderingContextImpl context;
    driverVersion = nullptr;
    Check(context.GetVersionString(nullptr, GL_VERSION, "WebGL 2.0 (") == nullptr);
    Check(context.lastError_ == GL_INVALID_OPERATION);
    driverVersion = reinterpret_cast<const GLubyte*>("driver");
    Check(context.GetVersionString(nullptr, GL_VERSION, "WebGL 2.0 (") != nullptr);
    Check(returnedString == "WebGL 2.0 (driver)");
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
)TEST";

void AppendBodies(std::string& result, const std::filesystem::path& file, std::initializer_list<const char*> markers)
{
    auto source = Read(file);
    for (const auto* marker : markers) {
        result += Extract(source, marker) + "\n";
    }
}

std::string ProductionBodies(const std::filesystem::path& module)
{
    std::string result;
    AppendBodies(result, module / "src/webgl_rendering_context_base_impl.cpp",
        { "WebGLBuffer* WebGLRenderingContextBaseImpl::GetValidBuffer(",
            "WebGLRenderbuffer* WebGLRenderingContextBaseImpl::GetValidRenderBuffer(",
            "GLenum WebGLRenderingContextBaseImpl::GetError_(", "template<class T>\nbool IsTextureParameterEnum(",
            "template<class T>\nGLenum CheckTextureParameterValue(" });
    AppendBodies(result, module / "src/webgl2_rendering_context_impl.cpp",
        { "napi_value WebGL2RenderingContextImpl::DeleteTransformFeedback(",
            "static GLenum CheckClientWaitSyncArguments(" });
    AppendBodies(result, module / "src/webgl_rendering_context_base.cpp",
        { "static bool IsStencilOperation(", "static bool IsValidLineWidth(", "static GLfloat ToGLLineWidth(" });
    AppendBodies(result, module / "src/webgl2_rendering_context_base.cpp", { "static bool CheckClientWaitSyncFlags(" });
    AppendBodies(result, module / "src/webgl2_rendering_context_override.cpp",
        { "static bool GetTextureUnitBinding(", "napi_value WebGL2RenderingContextImpl::GetVersionString(" });
    Replace(result, "LOGD(", "IgnoreLog(");
    Replace(result, "SET_ERROR(", "SetError(");
    return result;
}

std::string TimeoutDeclaration(const std::filesystem::path& module)
{
    auto header = Read(module / "include/context/webgl2_rendering_context_impl.h");
    auto start = header.find("static constexpr GLint64 MAX_CLIENT_WAIT_TIMEOUT_NS = ");
    auto end = header.find(';', start);
    if (start == std::string::npos || end == std::string::npos) {
        throw std::runtime_error("Missing client wait limit declaration");
    }
    return header.substr(start, end - start + 1);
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
        std::string fixtures = FIXTURES;
        Replace(fixtures, "/*MAX_WAIT_DECL*/", TimeoutDeclaration(module));
        int result = RunHarness(fixtures + ProductionBodies(module) + TESTS, argc, argv);
        if (result == EXIT_SUCCESS) {
            std::puts("PASS: 7 production-body groups (ASan/UBSan/leak checking)");
        }
        return result;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return EXIT_FAILURE;
    }
}
