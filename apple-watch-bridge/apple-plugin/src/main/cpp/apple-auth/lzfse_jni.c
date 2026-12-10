#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "lzfse/lzfse_internal.h"

#define MAX_PACKET (128 * 1024)
static void clear(void *buffer, size_t length) {
    volatile unsigned char *bytes = buffer;
    while (length--) *bytes++ = 0;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_applewatchandroid_bridge_NativeLzfse_decodeNative(JNIEnv *env, jclass type, jbyteArray encoded) {
    (void)type;
    jsize length = (*env)->GetArrayLength(env, encoded);
    if (length < 12 || length > MAX_PACKET) return NULL;
    unsigned char *source = calloc((size_t)length, 1), *destination = calloc(MAX_PACKET + 1, 1);
    lzfse_decoder_state *state = calloc(1, sizeof(*state));
    jbyteArray result = NULL;
    if (!source || !destination || !state) goto cleanup;
    (*env)->GetByteArrayRegion(env, encoded, 0, length, (jbyte *)source);
    if ((*env)->ExceptionCheck(env)) goto cleanup;
    state->src = state->src_begin = source;
    state->src_end = source + length;
    state->dst = state->dst_begin = destination;
    state->dst_end = destination + MAX_PACKET + 1;
    int status = lzfse_decode(state);
    size_t decoded = (size_t)(state->dst - destination);
    if (status != LZFSE_STATUS_OK || !state->end_of_stream || state->src != state->src_end || decoded < 1 || decoded > MAX_PACKET) goto cleanup;
    result = (*env)->NewByteArray(env, (jsize)decoded);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, (jsize)decoded, (jbyte *)destination);
cleanup:
    if (source) { clear(source, (size_t)length); free(source); }
    if (destination) { clear(destination, MAX_PACKET + 1); free(destination); }
    if (state) { clear(state, sizeof(*state)); free(state); }
    return result;
}
