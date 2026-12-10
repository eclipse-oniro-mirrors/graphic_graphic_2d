/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef OHOS_TEXT_GLOBAL_REF_H
#define OHOS_TEXT_GLOBAL_REF_H

#include <ani.h>

namespace OHOS::Text::ANI {
ani_status InitAniGlobalRef(ani_vm* vm);

class AniGlobalNamespace {
public:
    static AniGlobalNamespace& GetInstance()
    {
        static AniGlobalNamespace instance;
        return instance;
    }

    void Init(ani_env* env);

    ani_namespace text = nullptr;

private:
    AniGlobalNamespace() = default;
    ~AniGlobalNamespace() = default;
    AniGlobalNamespace(const AniGlobalNamespace&) = delete;
    AniGlobalNamespace& operator=(const AniGlobalNamespace&) = delete;
    AniGlobalNamespace(AniGlobalNamespace&&) = delete;
    AniGlobalNamespace& operator=(AniGlobalNamespace&&) = delete;
};

class AniGlobalClass {
public:
    static AniGlobalClass& GetInstance()
    {
        static AniGlobalClass instance;
        return instance;
    }

    void Init(ani_env* env);

    ani_class aniString = nullptr;
    ani_class aniArray = nullptr;
    ani_class aniMap = nullptr;
    ani_class aniDouble = nullptr;
    ani_class aniInt = nullptr;
    ani_class aniBoolean = nullptr;
    ani_class businessError = nullptr;
    ani_class globalResource = nullptr;
    ani_class fontCollection = nullptr;
    ani_class fontDescriptor = nullptr;
    ani_class paragraphBuilder = nullptr;
    ani_class paragraph = nullptr;
    ani_class run = nullptr;
    ani_class textLine = nullptr;
    ani_class lineTypeSet = nullptr;
    ani_class positionWithAffinity = nullptr;
    ani_class lineMetrics = nullptr;
    ani_class runMetrics = nullptr;
    ani_class font = nullptr;
    ani_class textBox = nullptr;
    ani_class range = nullptr;
    ani_class textStyle = nullptr;
    ani_class textShadow = nullptr;
    ani_class decoration = nullptr;
    ani_class rectStyle = nullptr;
    ani_class fontFeature = nullptr;
    ani_class fontVariation = nullptr;
    ani_class fontVariationAxis = nullptr;
    ani_class fontVariationInstance = nullptr;
    ani_class typographicBounds = nullptr;
    ani_class cleaner = nullptr;
    ani_class canvas = nullptr;
    ani_class paragraphStyle = nullptr;
    ani_class strutStyle = nullptr;
    ani_class textTab = nullptr;
    ani_class textTabInternal = nullptr;
    ani_class strutStyleInternal = nullptr;
    ani_class paragraphStyleInternal = nullptr;
    ani_class point = nullptr;
    ani_class path = nullptr;
    ani_class placeholderSpan = nullptr;
    ani_class textLayoutResult = nullptr;
    ani_class textRectSize = nullptr;

private:
    AniGlobalClass() = default;
    ~AniGlobalClass() = default;
    AniGlobalClass(const AniGlobalClass&) = delete;
    AniGlobalClass& operator=(const AniGlobalClass&) = delete;
    AniGlobalClass(AniGlobalClass&&) = delete;
    AniGlobalClass& operator=(AniGlobalClass&&) = delete;
};

class AniGlobalEnum {
public:
    static AniGlobalEnum& GetInstance()
    {
        static AniGlobalEnum instance;
        return instance;
    }

    void Init(ani_env* env);

    ani_enum fontWeight = nullptr;
    ani_enum fontWidth = nullptr;
    ani_enum fontEdging = nullptr;
    ani_enum affinity = nullptr;
    ani_enum textDirection = nullptr;
    ani_enum fontStyle = nullptr;
    ani_enum textBaseline = nullptr;
    ani_enum ellipsisMode = nullptr;
    ani_enum textDecorationType = nullptr;
    ani_enum textDecorationStyle = nullptr;
    ani_enum textBadgeType = nullptr;
    ani_enum lineHeightStyle = nullptr;
    ani_enum textProcessState = nullptr;
    ani_enum textDisplayState = nullptr;
    ani_enum textAlign = nullptr;
    ani_enum wordBreak = nullptr;
    ani_enum breakStrategy = nullptr;
    ani_enum textHeightBehavior = nullptr;
    ani_enum textVerticalAlign = nullptr;

private:
    AniGlobalEnum() = default;
    ~AniGlobalEnum() = default;
    AniGlobalEnum(const AniGlobalEnum&) = delete;
    AniGlobalEnum& operator=(const AniGlobalEnum&) = delete;
    AniGlobalEnum(AniGlobalEnum&&) = delete;
    AniGlobalEnum& operator=(AniGlobalEnum&&) = delete;
};

class AniGlobalMethod {
public:
    static AniGlobalMethod& GetInstance()
    {
        static AniGlobalMethod instance;
        return instance;
    }

    void Init(ani_env* env);

    ani_method map = nullptr;
    ani_method mapSet = nullptr;
    ani_method businessErrorCtor = nullptr;
    ani_method arrayCtor = nullptr;
    ani_method arraySet = nullptr;
    ani_method doubleCtor = nullptr;
    ani_method doubleGet = nullptr;
    ani_method intCtor = nullptr;
    ani_method intGet = nullptr;
    ani_method booleanCtor = nullptr;
    ani_method booleanGet = nullptr;
    ani_method fontCollection = nullptr;
    ani_method fontCollectionGetNative = nullptr;
    ani_method paragraphBuilderGetNative = nullptr;
    ani_method paragraph = nullptr;
    ani_method paragraphGetNative = nullptr;
    ani_method paragraphBuilderCtor = nullptr;
    ani_method run = nullptr;
    ani_method runGetNative = nullptr;
    ani_method textLine = nullptr;
    ani_method textLineGetNative = nullptr;
    ani_method lineTypesetCtor = nullptr;
    ani_method lineTypesetGetNative = nullptr;
    ani_method fontDescriptorCtor = nullptr;
    ani_method canvasGetNative = nullptr;
    ani_method lineMetricsCtor = nullptr;
    ani_method fontDescriptorGetPath = nullptr;
    ani_method fontDescriptorGetPostScriptName = nullptr;
    ani_method fontDescriptorGetFullName = nullptr;
    ani_method fontDescriptorGetFontFamily = nullptr;
    ani_method fontDescriptorGetFontSubfamily = nullptr;
    ani_method fontDescriptorGetWeight = nullptr;
    ani_method fontDescriptorGetWidth = nullptr;
    ani_method fontDescriptorGetItalic = nullptr;
    ani_method fontDescriptorGetMonoSpace = nullptr;
    ani_method fontDescriptorGetSymbolic = nullptr;
    ani_method fontDescriptorGetVariationAxisRecords = nullptr;
    ani_method fontDescriptorGetVariationInstanceRecords = nullptr;
    ani_method positionWithAffinity = nullptr;
    ani_method paragraphStyleMaxLines = nullptr;
    ani_method paragraphStyleTextStyle = nullptr;
    ani_method paragraphStyleTextDirection = nullptr;
    ani_method paragraphStyleAlign = nullptr;
    ani_method paragraphStyleWordBreak = nullptr;
    ani_method paragraphStyleBreakStrategy = nullptr;
    ani_method paragraphStyleTextHeightBehavior = nullptr;
    ani_method paragraphStyleStrutStyle = nullptr;
    ani_method paragraphStyleTab = nullptr;
    ani_method paragraphStyleTrailingSpaceOptimized = nullptr;
    ani_method paragraphStyleAutoSpace = nullptr;
    ani_method paragraphStyleCompressHeadPunctuation = nullptr;
    ani_method paragraphStylePunctuationOverflow = nullptr;
    ani_method paragraphStyleVerticalAlign = nullptr;
    ani_method paragraphStyleIncludeFontPadding = nullptr;
    ani_method paragraphStyleFallbackLineSpacing = nullptr;
    ani_method paragraphStyleOrphanCharOptimization = nullptr;
    ani_method paragraphStyleLineSpacing = nullptr;
    ani_method paragraphStyleFirstLineIndent = nullptr;
    ani_method paragraphStyleTailIndents = nullptr;
    ani_method paragraphStyleHeadIndents = nullptr;
    ani_method strutStyleFontStyle = nullptr;
    ani_method strutStyleFontWidth = nullptr;
    ani_method strutStyleFontWeight = nullptr;
    ani_method strutStyleFontSize = nullptr;
    ani_method strutStyleHeight = nullptr;
    ani_method strutStyleLeading = nullptr;
    ani_method strutStyleForceHeight = nullptr;
    ani_method strutStyleEnabled = nullptr;
    ani_method strutStyleHeightOverride = nullptr;
    ani_method strutStyleHalfLeading = nullptr;
    ani_method strutStyleFontFamilies = nullptr;
    ani_method textTabAlignment = nullptr;
    ani_method textTabLocation = nullptr;
    ani_method textStyleCtor = nullptr;
    ani_method textStyleColor = nullptr;
    ani_method textStyleFontWeight = nullptr;
    ani_method textStyleFontWidth = nullptr;
    ani_method textStyleFontStyle = nullptr;
    ani_method textStyleBaseline = nullptr;
    ani_method textStyleFontFamilies = nullptr;
    ani_method textStyleFontTypefaces = nullptr;
    ani_method textStyleFontSize = nullptr;
    ani_method textStyleLetterSpacing = nullptr;
    ani_method textStyleWordSpacing = nullptr;
    ani_method textStyleHeightScale = nullptr;
    ani_method textStyleHalfLeading = nullptr;
    ani_method textStyleHeightOnly = nullptr;
    ani_method textStyleEllipsis = nullptr;
    ani_method textStyleEllipsisMode = nullptr;
    ani_method textStyleLocale = nullptr;
    ani_method textStyleBaselineShift = nullptr;
    ani_method textStyleDecoration = nullptr;
    ani_method textStyleTextShadows = nullptr;
    ani_method textStyleFontFeatures = nullptr;
    ani_method textStyleFontVariations = nullptr;
    ani_method textStyleBackgroundRect = nullptr;
    ani_method textStyleBadgeType = nullptr;
    ani_method textStyleMaxLineHeight = nullptr;
    ani_method textStyleMinLineHeight = nullptr;
    ani_method textStyleLineHeightStyle = nullptr;
    ani_method textStyleFontEdging = nullptr;
    ani_method decorationCtor = nullptr;
    ani_method decorationDecorationType = nullptr;
    ani_method decorationDecorationStyle = nullptr;
    ani_method decorationDecorationThicknessScale = nullptr;
    ani_method decorationDecorationColor = nullptr;
    ani_method pointX = nullptr;
    ani_method pointY = nullptr;
    ani_method textShadowCtor = nullptr;
    ani_method textShadowBlurRadius = nullptr;
    ani_method textShadowColor = nullptr;
    ani_method textShadowPoint = nullptr;
    ani_method fontFeatureCtor = nullptr;
    ani_method fontFeatureName = nullptr;
    ani_method fontFeatureValue = nullptr;
    ani_method fontVariationCtor = nullptr;
    ani_method fontVariationAxis = nullptr;
    ani_method fontVariationValue = nullptr;
    ani_method fontVariationIsNormalized = nullptr;
    ani_method fontVariationAxisCtor = nullptr;
    ani_method fontVariationInstanceCtor = nullptr;
    ani_method rectStyleCtor = nullptr;
    ani_method rectStyleColor = nullptr;
    ani_method rectStyleLeftTopRadius = nullptr;
    ani_method rectStyleRightTopRadius = nullptr;
    ani_method rectStyleRightBottomRadius = nullptr;
    ani_method rectStyleLeftBottomRadius = nullptr;
    ani_method rectStyleBorderColor = nullptr;
    ani_method rectStyleBorderWidth = nullptr;
    ani_method pathGetNative = nullptr;
    ani_method placeholderSpanWidth = nullptr;
    ani_method placeholderSpanHeight = nullptr;
    ani_method placeholderSpanAlign = nullptr;
    ani_method placeholderSpanBaseline = nullptr;
    ani_method placeholderSpanBaselineOffset = nullptr;
    ani_method globalResourceId = nullptr;
    ani_method globalResourceBundleName = nullptr;
    ani_method globalResourceModuleName = nullptr;
    ani_method globalResourceParams = nullptr;
    ani_method globalResourceType = nullptr;
    ani_method runMetricsCtor = nullptr;
    ani_method fontCtor = nullptr;
    ani_method rangeCtor = nullptr;
    ani_method rangeStart = nullptr;
    ani_method rangeEnd = nullptr;
    ani_method textRectSizeCtor = nullptr;
    ani_method textRectSizeWidth = nullptr;
    ani_method textRectSizeHeight = nullptr;
    ani_method textBoxCtor = nullptr;
    ani_method typographicBoundsCtor = nullptr;
    ani_method textLayoutResultCtor = nullptr;
    ani_method textTabInternalCtor = nullptr;
    ani_method strutStyleInternalCtor = nullptr;
    ani_method paragraphStyleInternalCtor = nullptr;

private:
    AniGlobalMethod() = default;
    ~AniGlobalMethod() = default;
    AniGlobalMethod(const AniGlobalMethod&) = delete;
    AniGlobalMethod& operator=(const AniGlobalMethod&) = delete;
    AniGlobalMethod(AniGlobalMethod&&) = delete;
    AniGlobalMethod& operator=(AniGlobalMethod&&) = delete;

    void InitBaseMethod(ani_env* env);
    void InitCommonMethod(ani_env* env);
    void InitFontDescriptorMethod(ani_env* env);
    void InitParagraphStyleMethod(ani_env* env);
    void InitStrutStyleMethod(ani_env* env);
    void InitTextStyleMethod(ani_env* env);
    void InitDecorationMethod(ani_env* env);
    void InitTextShadowMethod(ani_env* env);
    void InitFontFeatureMethod(ani_env* env);
    void InitFontVariationMethod(ani_env* env);
    void InitFontVariationAxisMethod(ani_env* env);
    void InitFontVariationInstanceMethod(ani_env* env);
    void InitRectStyleMethod(ani_env* env);
    void InitTextLayoutResultMethod(ani_env* env);
    void InitPlaceholderMethod(ani_env* env);
    void InitGlobalResourceMethod(ani_env* env);
    void InitRangeMethod(ani_env* env);
    void InitPointMethod(ani_env* env);
    void InitTextTabMethod(ani_env* env);
    void InitTextRectSizeMethod(ani_env* env);
    void InitParagraphStyleInternalMethod(ani_env* env);
};

class AniGlobalField {
public:
    static AniGlobalField& GetInstance()
    {
        static AniGlobalField instance;
        return instance;
    }

    void Init(ani_env* env);

    ani_field typefaceNativeObj = nullptr;

private:
    AniGlobalField() = default;
    ~AniGlobalField() = default;
    AniGlobalField(const AniGlobalField&) = delete;
    AniGlobalField& operator=(const AniGlobalField&) = delete;
    AniGlobalField(AniGlobalField&&) = delete;
    AniGlobalField& operator=(AniGlobalField&&) = delete;
};
} // namespace OHOS::Text::ANI
#endif // OHOS_TEXT_GLOBAL_REF_H