package dev.applewatchandroid.bridge;

import java.util.UUID;

/** One explicit sign-in, gated by a fresh native read showing no existing Apple Account. */
final class NativeAccountInstallation {
    private boolean empty;
    private long observedAt,deadline;
    private UUID pending;
    private int identities;
    private UUID identityIdentifier;
    private java.util.List<NativeIdmsIdentity.Scope> identityScopes=java.util.List.of();
    private boolean identityWrite;
    void observe(NativeAccountSyncCodec.Status status,long now) {
        empty=status.success() && status.appleAccounts()==0;observedAt=now;
        identities=status.idmsAccounts();identityScopes=status.identityScopes();
        identityIdentifier=status.identityIdentifier();
    }
    byte[] begin(UUID request,long expires,long now,String command,byte[] payload) {
        requireFresh(request,expires,now);
        boolean identity=command.startsWith(NativeAccountInstallCodec.IDENTITY);
        byte[] prepared=null;
        if(identity || command.startsWith(NativeAccountInstallCodec.SETUP)) {
            var scope=NativeAccountInstallCodec.identityScope(payload);
            boolean matching=identities==1 && identityScopes.size()==1 && identityScopes.contains(scope);
            if(identity && matching) {
                if(identityIdentifier==null)throw new IllegalStateException("Watch source identity identifier unavailable");
                prepared=NativeAccountInstallCodec.identityRefresh(payload,identityIdentifier,request);
            } else if(identity?identities!=0:!matching)throw new IllegalStateException("Watch source identity unavailable");
        }
        begin(request,expires,now);identityWrite=identity;return prepared==null?payload.clone():prepared;
    }
    void begin(UUID request,long expires,long now) {
        requireFresh(request,expires,now);
        empty=false;pending=request;deadline=expires;
    }
    private void requireFresh(UUID request,long expires,long now) {
        if(request==null || pending!=null && now<deadline || !empty || now<observedAt || now-observedAt>30_000
                || expires<=now || expires-now>60_000)throw new IllegalStateException("Watch account sign-in unavailable");
    }
    boolean identityWrite(){return identityWrite;}
    NativeAccountInstallCodec.Reply receive(byte[] bytes,long now) {
        if(pending==null)return null;
        if(now>=deadline){pending=null;return null;}
        var reply=NativeAccountInstallCodec.response(bytes);if(!pending.equals(reply.request()))return null;
        pending=null;return reply;
    }
    void reset(){empty=false;pending=null;deadline=observedAt=0;identities=0;identityScopes=java.util.List.of();identityIdentifier=null;identityWrite=false;}
}
