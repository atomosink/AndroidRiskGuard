#include <string.h>
#include <stdlib.h>
#include <jni.h>
#include "seccomp_check.h"
#include "library_check.h"
#include "lsposed_check.h"
#include "inlinehook_check.h"
#include "plt_check.h"
#include "riskmem_check.h"
#include "binder/pkginfo.h"
#include "crypto/sha256.h"

JNIEXPORT jint JNICALL NativeDetectLib(JNIEnv *env, jclass clazz, jstring libName) {
    const char *lib = (*env)->GetStringUTFChars(env, libName, NULL);
    if (!lib) return -1;
    int result = check_library_integrity(lib);
    (*env)->ReleaseStringUTFChars(env, libName, lib);
    return result;
}

JNIEXPORT jint JNICALL NativeDetectLSPosed(JNIEnv *env, jclass clazz) {
    return check_lsposed();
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

JNIEXPORT jint JNICALL NativeDetectSignature(JNIEnv *env, jclass clazz) {
    static const unsigned char expected_xor[32] = {
        0xC7, 0xD6, 0x01, 0xDD, 0x41, 0x0A, 0x9B, 0xB6,
        0x71, 0x39, 0xD2, 0x32, 0x5F, 0x36, 0x94, 0xB1,
        0xCC, 0xEE, 0x98, 0x3C, 0x43, 0x16, 0x33, 0xBC,
        0x1F, 0x7C, 0x6F, 0x68, 0x78, 0x63, 0x98, 0xEE,
    };
    unsigned char *certificate;
    unsigned char hash[32];
    unsigned int mismatch = 0;
    size_t certificate_length = 0;

    (void)env;
    (void)clazz;
    certificate = get_signature_from_binder("io.github.atomosink.riskdetector", &certificate_length);
    if (!certificate || certificate_length == 0) {
        free(certificate);
        return 0;
    }
    sha256(certificate, certificate_length, hash);
    for (size_t i = 0; i < sizeof(hash); ++i) {
        mismatch |= (unsigned int)(hash[i] ^ expected_xor[i] ^ 0x37);
    }
    memset(certificate, 0, certificate_length);
    free(certificate);
    memset(hash, 0, sizeof(hash));
    return mismatch == 0 ? 1 : 0;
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
        {"Func2", "()I", (void *)NativeDetectLSPosed},
        {"Func3", "()I", (void *)NativeDetectInlineHook},
        {"Func4", "()I", (void *)NativeDetectSeccomp},
        {"Func5", "()I", (void *)NativeDetectPltHook},
        {"Func6", "()I", (void *)NativeDetectHookFrame},
        {"Func7", "()I", (void *)NativeDetectSignature},
    };
    if ((*env)->RegisterNatives(env, clazz, methods,
           sizeof(methods)/sizeof(methods[0])) < 0) {
        (*env)->DeleteLocalRef(env, clazz);
        return JNI_ERR;
    }
    (*env)->DeleteLocalRef(env, clazz);
    return JNI_VERSION_1_6;
}
