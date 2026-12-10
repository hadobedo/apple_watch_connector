package dev.applewatchandroid.bridge;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeAccountInstallTest {
    private static String accountCommand(java.util.UUID id,String username,char[] password) {
        return NativeAccountInstallCodec.command(id,username,password,new NativeAccountInstallCodec.Companion("synthetic-companion-profile",java.util.UUID.fromString("00000000-0000-0000-0000-000000000003")));
    }

    private static final UUID ID=UUID.fromString("00000000-0000-0000-0000-000000000001");
    @Test public void nativeTemplateCarriesOnlyExplicitPasswordAndNeverClaimsAuthentication() {
        char[] password="synthetic-new-password".toCharArray();String command=accountCommand(ID,"synthetic-new@example.invalid",password);
        assertArrayEquals(new char[password.length],password);
        byte[] bytes=NativeAccountInstallCodec.payload(command,ID);
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(bytes);var objects=(List<?>)root.get("$objects");
        var reader=new NativeAccountSyncCodec.Reader(objects);var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));
        // ACRemoteDeviceCommandAddAccount is "new" on both Watch 21S71 and iOS 17.
        // "add-account" serializes but has no dispatcher branch or completion callback.
        var payload=reader.dictionary(message.get("pld"));assertEquals("new",reader.value(payload.get("cmd")));
        var options=reader.dictionary(payload.get("opt"));
        assertEquals("synthetic-companion-profile",reader.value(options.get("AASaveOptionCompanionDeviceClientInfo")));
        assertEquals("00000000-0000-0000-0000-000000000003",reader.value(options.get("AASaveOptionCompanionDeviceUDID")));
        var account=reader.object(payload.get("acc"),"ACAccount");assertEquals(false,reader.value(account.get("authenticated")));
        assertEquals(true,reader.value(account.get("supportsAuthentication")));assertEquals(true,reader.value(account.get("active")));
        assertEquals("synthetic-new@example.invalid",reader.value(account.get("username")));
        var type=reader.object(account.get("accountType"),"ACAccountType");assertEquals("com.apple.account.AppleAccount",reader.value(type.get("identifier")));
        var credential=reader.object(account.get("credential"),"ACAccountCredential");var items=reader.dictionary(credential.get("credentialItems"));
        assertEquals("synthetic-new-password",reader.value(items.get("password")));
        var properties=reader.dictionary(account.get("accountProperties"));assertEquals("primary",reader.value(properties.get("accountClass")));
        assertEquals(true,reader.value(properties.get("primaryAccount")));
        assertFalse(OperationalCommandPolicy.isAllowed(command));assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountInstallCodec.PREFIX));
        assertThrows(IllegalArgumentException.class,()->NativeAccountInstallCodec.payload(command,UUID.randomUUID()));
    }
    @Test public void changedCommandFlagsAndAccountTypeAreRejected() {
        String command=accountCommand(ID,"synthetic@example.invalid","synthetic-password".toCharArray());
        byte[] bytes=NativeAccountInstallCodec.payload(command,ID);
        for(Object original:List.of("new","com.apple.account.AppleAccount",false)) {
            var decoded=(Map<?,?>)AppleBinaryPropertyList.decode(bytes);var root=new HashMap<Object,Object>(decoded);
            var objects=new ArrayList<Object>((List<?>)root.get("$objects"));root.put("$objects",objects);
            objects.set(objects.indexOf(original),original.equals(false)?true:"invalid-change");
            String changed=NativeAccountInstallCodec.PREFIX+Base64.getEncoder().encodeToString(AppleBinaryPropertyList.encode(root));
            assertThrows(IllegalArgumentException.class, () -> NativeAccountInstallCodec.payload(changed, ID));
        }
        assertThrows(IllegalArgumentException.class,()->accountCommand(ID," ","secret".toCharArray()));
    }
    @Test public void unsupportedAddAccountSpellingIsRejectedBeforeItCanBlockWatchQueue() {
        String command=accountCommand(ID,"synthetic@example.invalid","synthetic-password".toCharArray());
        var decoded=(Map<?,?>)AppleBinaryPropertyList.decode(NativeAccountInstallCodec.payload(command,ID));
        var root=new HashMap<Object,Object>(decoded);
        var objects=new ArrayList<Object>((List<?>)root.get("$objects"));root.put("$objects",objects);
        objects.set(objects.indexOf("new"),"add-account");
        String invalid=NativeAccountInstallCodec.PREFIX+Base64.getEncoder().encodeToString(AppleBinaryPropertyList.encode(root));
        assertThrows(IllegalArgumentException.class, () -> NativeAccountInstallCodec.payload(invalid, ID));
    }
    @Test public void passwordWhitespaceUnicodeAndPunctuationSurviveThePrivateIdsFrame() {
        String secret=" synthetic-🔒-é-$`\\\n password ";UUID epoch=UUID.randomUUID();
        String command=accountCommand(ID,"synthetic@example.invalid",secret.toCharArray());
        byte[] nativePayload = NativeAccountInstallCodec.payload(command, ID);
        Map<?, ?> root;
        try (var frame = new IdsExtensionFrame(epoch, NativeAccountSyncCodec.TOPIC,
                IdsSocketPairCodec.COMMAND_DATA, -1, ID, null, false, 0, 2, nativePayload);
                var restored = IdsExtensionFrame.decode(frame.encode())) {
            assertEquals(epoch, restored.epoch());
            assertFalse(restored.toString().contains(secret));
            root = (Map<?, ?>) AppleBinaryPropertyList.decode(restored.payload());
        }
        var reader=new NativeAccountSyncCodec.Reader((List<?>)root.get("$objects"));
        var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));var payload=reader.dictionary(message.get("pld"));
        var account=reader.object(payload.get("acc"),"ACAccount");var credential=reader.object(account.get("credential"),"ACAccountCredential");
        assertEquals(secret,reader.value(reader.dictionary(credential.get("credentialItems")).get("password")));
    }
    @Test public void installationRequiresFreshEmptyAccountReadAndCannotReplayAfterReconnect() throws Exception {
        var state=new NativeAccountInstallation();
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,0));
        state.observe(new NativeAccountSyncCodec.Status(UUID.randomUUID(),true,2,1,0),0);
        assertThrows(IllegalStateException.class,()->state.begin(ID,1000,0));
        state.observe(new NativeAccountSyncCodec.Status(UUID.randomUUID(),true,2,0,0),0);
        assertThrows(IllegalStateException.class,()->state.begin(ID,40_000,30_001));
        state.observe(new NativeAccountSyncCodec.Status(UUID.randomUUID(),true,2,0,0),100);
        state.begin(ID,1000,100);assertThrows(IllegalStateException.class,()->state.begin(ID,1000,101));
        byte[] reply;try(var input=getClass().getResourceAsStream("/accounts/empty-reply-ios17-native.bplist")){reply=input.readAllBytes();}
        assertEquals(new NativeAccountInstallCodec.Reply(ID,true,null),state.receive(reply,101));
        assertNull(state.receive(reply,102));assertThrows(IllegalStateException.class,()->state.begin(ID,1000,103));
        state.observe(new NativeAccountSyncCodec.Status(UUID.randomUUID(),true,2,0,0),200);state.begin(ID,1000,200);state.reset();assertNull(state.receive(reply,201));
    }
    @Test public void nativeSaveAndVerificationFailureRepliesAreDecodedSeparately() throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/install-success-ios17-native.bplist")) {
            assertEquals(new NativeAccountInstallCodec.Reply(ID,true,null),NativeAccountInstallCodec.response(input.readAllBytes()));
        }
        try(var input=getClass().getResourceAsStream("/accounts/install-failure-ios17-native.bplist")) {
            assertEquals(new NativeAccountInstallCodec.Reply(ID,false,-20101L,List.of(new NativeAccountInstallCodec.ErrorInfo("com.apple.AuthKit",-20101L))),NativeAccountInstallCodec.response(input.readAllBytes()));
        }
    }
    @Test public void nativeCredentialErrorKeepsOnlyPublicDomainAndNumericUnderlyingCodes() throws Exception {
        try(var input=getClass().getResourceAsStream("/accounts/install-credential-failure-ios17-native.bplist")) {
            var reply=NativeAccountInstallCodec.response(input.readAllBytes());
            assertFalse(reply.success());assertEquals(Long.valueOf(-7006),reply.errorCode());
            assertEquals(List.of(new NativeAccountInstallCodec.ErrorInfo("AKAuthenticationError",-7006L),
                    new NativeAccountInstallCodec.ErrorInfo("AKAuthenticationServerError",-20101L)),reply.errors());
            assertFalse(reply.toString().contains("synthetic-private-text"));
        }
    }

}
