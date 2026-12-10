package dev.applewatchandroid.bridge;

import java.util.UUID;

/** One bounded read in the current transport epoch; cleared when that epoch ends. */
final class NativeAccountSyncSession {
    private UUID pending;
    private long deadline;
    byte[] begin(UUID request,long expires,long now) {
        if(request==null || expires<=now || expires-now>60_000 || pending!=null && now<deadline)
            throw new IllegalArgumentException("Account status read unavailable");
        byte[] payload=NativeAccountSyncCodec.request(request);
        pending=request;deadline=expires;return payload;
    }
    NativeAccountSyncCodec.Status receive(byte[] payload,long now) {
        if(pending==null)return null;
        if(now>=deadline) { reset();return null; }
        var status=NativeAccountSyncCodec.response(payload);
        if(!pending.equals(status.request()))return null;
        reset();return status;
    }
    void reset() { pending=null;deadline=0; }
}
