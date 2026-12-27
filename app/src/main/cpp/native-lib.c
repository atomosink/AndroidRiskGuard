#include <string.h>
#include <stdlib.h>
#include <jni.h>
#include "seccomp_check.h"
#include "library_check.h"
#include "inlinehook_check.h"
#include "plt_check.h"
#include "riskmem_check.h"
#include "dbi_check.h"
#include "poirot_check.h"
#include "kernel_su_check.h"

JNIEXPORT jint JNICALL NativeDetectLib(JNIEnv *env, jclass clazz, jstring libName) {
    const char *lib = (*env)->GetStringUTFChars(env, libName, NULL);
    if (!lib) return -1;
    int result = check_library_integrity(lib);
    (*env)->ReleaseStringUTFChars(env, libName, lib);
    return result;
}

JNIEXPORT jint JNICALL NativeDetectInlineHook(JNIEnv *env, jclass clazz) {
    return check_inline_hook();
}

JNIEXPORT jint JNICALL NativeDetectPltHook(JNIEnv *env, jclass clazz) {
    return check_plt_hook();
}

JNIEXPORT jint JNICALL NativeDetectHookFrame(JNIEnv *env, jclass clazz) {
    char risk[64] = {0};
    check_hook_trampoline(risk, sizeof(risk));
    return strcmp(risk, "ShadowHook") == 0 ? 1
         : strcmp(risk, "ByteHook") == 0 ? 2 : 0;
}

JNIEXPORT jint JNICALL NativeDetectSeccomp(JNIEnv *env, jclass clazz) {
    return check_seccomp_filter();
}

JNIEXPORT jint JNICALL NativeDetectDbiTrace(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return check_dbi_trace();
}

JNIEXPORT jint JNICALL NativeDetectPoirotHook(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return check_poirot_hook();
}

JNIEXPORT jint JNICALL NativeDetectKernelSu(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return check_kernel_su_selinux();
}

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv* env = NULL;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass clazz = (*env)->FindClass(env, "io/github/atomosink/riskdetector/Main");
    if (!clazz) {
        return JNI_ERR;
    }
    static JNINativeMethod methods[] = {
        {"Func", "(Ljava/lang/String;)I", (void *)NativeDetectLib},
        {"Func3", "()I", (void *)NativeDetectInlineHook},
        {"Func4", "()I", (void *)NativeDetectSeccomp},
        {"Func5", "()I", (void *)NativeDetectPltHook},
        {"Func6", "()I", (void *)NativeDetectHookFrame},
        {"Func7", "()I", (void *)NativeDetectDbiTrace},
        {"Func8", "()I", (void *)NativeDetectPoirotHook},
        {"Func9", "()I", (void *)NativeDetectKernelSu},
    };
    if ((*env)->RegisterNatives(env, clazz, methods, sizeof(methods)/sizeof(methods[0])) < 0) {
        (*env)->DeleteLocalRef(env, clazz);
        return JNI_ERR;
    }
    (*env)->DeleteLocalRef(env, clazz);
    return JNI_VERSION_1_6;
}
