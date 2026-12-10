package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import static org.junit.Assert.*;

public class AppleTrustRecoveryReadTest {
    @Test public void recoveryMetadataAcceptsUnsignedIntegersAndAnEncodedValueAboveTheOrdinaryTextLimit()throws Exception {
        byte[] wide;
        try(var input=getClass().getResourceAsStream("/accounts/escrow-metadata-unsigned64.bplist")){wide=input.readAllBytes();}
        byte[] large=AppleBinaryPropertyList.encode(Map.of("bottleID","synthetic-other-bottle","padding",new byte[40000]));
        String encoded=Base64.getEncoder().encodeToString(large);assertTrue(encoded.length()>32768);
        byte[] listing=AppleAuthenticationPlist.encode(Map.of("success",true,"metadataList",List.of(
                Map.of("label","synthetic-record","metadata",Base64.getEncoder().encodeToString(wide)),
                Map.of("label","synthetic-large-record","metadata",encoded))));
        var inventory=AppleTrustRecoveryRead.replay(frame(fixture("responseWire")),listing);
        assertEquals(2,inventory.result().escrowRecords());assertEquals(0,inventory.result().unreadableRecords());assertEquals(1,inventory.result().recoverableRecords());
        assertEquals(Integer.valueOf(2),inventory.diagnostics().get("metaBottlePresent"));
        assertThrows(AppleAuthenticationPlist.DecodingException.class,()->AppleAuthenticationPlist.decode(wide));
    }
    @Test public void offlineReplayClassifiesFoldedBase64WithoutExposingRecordValues()throws Exception {
        byte[] metadata=AppleBinaryPropertyList.encode(Map.of("bottleID","synthetic-bottle"));
        String encoded=Base64.getMimeEncoder(16,new byte[]{'\n'}).encodeToString(metadata);
        byte[] listing=AppleAuthenticationPlist.encode(Map.of("success",true,"metadataList",List.of(Map.of("label","synthetic-record","metadata",encoded))));
        var inventory=AppleTrustRecoveryRead.replay(frame(fixture("responseWire")),listing);
        assertEquals(1,inventory.result().unreadableRecords());
        assertEquals(Integer.valueOf(1),inventory.diagnostics().get("metaFoldedString"));
        assertEquals(Integer.valueOf(1),inventory.diagnostics().get("metaFailure_BASE64"));
        assertTrue(inventory.diagnostics().keySet().stream().noneMatch(key->key.contains("synthetic")));
    }
    private static final String DEVICE="00000000-0000-4000-8000-000000000001";
    private static final String PROFILE="<synthetic-model> <Android;synthetic-os;synthetic-build> <synthetic-client>";
    private static Map<String,String> headers(){return Map.of("X-Mme-Device-Id",DEVICE,"X-MMe-Client-Info",PROFILE,"X-Apple-I-MD","synthetic-proof");}
    private static AppleAccountCredentials account(){return AppleAccountCredentials.verified("synthetic@example.invalid","synthetic-alt-dsid","synthetic-pet",Map.of());}
    private static byte[] fixture(String name)throws IOException {
        try(var input=AppleTrustRecoveryReadTest.class.getResourceAsStream("/accounts/cloudkit-viable-ios17-"+name+".bin")){return input.readAllBytes();}
    }
    private static byte[] frame(byte[] bytes){var out=new ByteArrayOutputStream();varint(out,bytes.length);out.writeBytes(bytes);return out.toByteArray();}
    private static AppleAuthenticationClient.Reply plist(Map<String,?> values){return new AppleAuthenticationClient.Reply(200,AppleAuthenticationPlist.encode(values));}
    private static AppleAuthenticationClient.Reply delegate(){return delegate("synthetic-dsid");}
    private static AppleAuthenticationClient.Reply delegate(Object dsid){
        var tokens=Map.of("cloudKitToken","synthetic-cloud-token","mmeAuthToken","synthetic-mme-token");
        return plist(Map.of("status",0L,"dsid",dsid,"delegates",Map.of("com.apple.mobileme",Map.of("status",0L,"service-data",Map.of("tokens",tokens)))));
    }
    private static AppleAuthenticationClient.Reply container(String gateway){return new AppleAuthenticationClient.Reply(200,
            ("{\"cloudKitUserId\":\"synthetic-user\",\"cloudKitDatabaseUrl\":\"https://p12-ckdatabase.icloud.com/private\",\"cloudKitCodeGatewayUrl\":\""+gateway+"\"}").getBytes(StandardCharsets.UTF_8));}
    private static AppleAuthenticationClient.Reply records(){
        byte[] metadata=AppleBinaryPropertyList.encode(Map.of("bottleID","different-from-record-label"));
        return plist(Map.of("success",true,"metadataList",List.of(Map.of("label","synthetic-record","metadata",metadata),
                Map.of("label","not-viable","metadata",Base64.getEncoder().encodeToString(metadata)))));
    }
    @Test public void escrowListingLargerThanAuthenticationEnvelopeRemainsReadable()throws Exception {
        // The owner received 575853 bytes at ESCROW. Reproduce the size boundary with synthetic records.
        byte[] metadata=AppleBinaryPropertyList.encode(Map.of("bottleID","synthetic-bottle","padding","x".repeat(4000)));
        String encoded=Base64.getEncoder().encodeToString(metadata);
        var xml=new StringBuilder("<plist version=\"1.0\"><dict><key>success</key><true/><key>metadataList</key><array>");
        for(int i=0;i<128;i++)xml.append("<dict><key>label</key><string>")
                .append(i==0?"synthetic-record":"synthetic-record-"+i)
                .append("</string><key>metadata</key><data>").append(encoded).append("</data></dict>");
        byte[] listing=xml.append("</array></dict></plist>").toString().getBytes(StandardCharsets.UTF_8);
        assertTrue(listing.length>512*1024);assertTrue(listing.length<2*1024*1024);
        int[] calls={0};
        try(var account=account()) {
            var result=AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,http,body)->switch(calls[0]++) {
                case 0 -> delegate();case 1 -> container("https://gateway.icloud.com/code");
                case 2 -> new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                case 3 -> new AppleAuthenticationClient.Reply(200,listing);
                default -> throw new AssertionError("Unexpected request");
            });
            assertEquals(128,result.escrowRecords());assertEquals(1,result.recoverableRecords());assertEquals(0,result.unreadableRecords());
        }
        assertEquals(4,calls[0]);
    }
    @Test public void recoveryUsesProviderApplicationProfileAndUserAgent()throws Exception {
        String profile="<synthetic-model> <macOS;13.1;22C65> <synthetic-aoskit>",agent="synthetic-akd/1";
        var provider=new AppleAuthenticationClient.Anisette() {
            public Map<String,String> headers(){throw new AssertionError("Recovery must select its application profile");}
            public Map<String,String> recoveryHeaders(){var values=new HashMap<>(AppleTrustRecoveryReadTest.headers());values.put("X-MMe-Client-Info",profile);return values;}
            public String userAgent(){return agent;}
        };
        int[] calls={0};
        try(var account=account()) {
            AppleTrustRecoveryRead.check(account,provider,(url,http,body)->{
                assertEquals(profile,http.get("X-MMe-Client-Info"));assertEquals(agent,http.get("User-Agent"));
                return switch(calls[0]++) {
                    case 0 -> delegate();case 1 -> container("https://gateway.icloud.com/code");
                    case 2 -> new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                    case 3 -> records();default -> throw new AssertionError("Unexpected request");
                };
            });
        }
        assertEquals(4,calls[0]);
    }
    @Test public void cloudKitRequestMatchesIndependentNativeIos17Serialization()throws Exception {
        var nativeRequest=fields(fixture("requestWire"));
        byte[] wire=AppleTrustRecoveryRead.viableRequest(DEVICE,PROFILE.replace(";synthetic-os;","; synthetic-os;"));var reader=new ByteArrayInputStream(wire);
        assertEquals(reader.available()-2,readVarint(reader)); // This fixture's frame length occupies two bytes.
        var actual=fields(reader.readAllBytes());assertEquals(nativeRequest.keySet(),actual.keySet());
        var expectedHeader=fields((byte[])nativeRequest.get(1));var actualHeader=fields((byte[])actual.get(1));
        assertEquals(expectedHeader.keySet(),actualHeader.keySet());
        UUID.fromString(text(actualHeader.get(26)));expectedHeader.remove(26);actualHeader.remove(26);
        equalFields(expectedHeader,actualHeader);
        var expectedOperation=fields((byte[])nativeRequest.get(2));var actualOperation=fields((byte[])actual.get(2));
        UUID.fromString(text(actualOperation.get(1)));expectedOperation.remove(1);actualOperation.remove(1);equalFields(expectedOperation,actualOperation);
        assertArrayEquals((byte[])nativeRequest.get(1101),(byte[])actual.get(1101));
        assertFalse(expectedHeader.containsKey(1)); // No token in the protobuf header.
    }
    @Test public void nativeResponseIsReadWithoutLoggingOrExposingRecordLabels()throws Exception {
        var result=AppleTrustRecoveryRead.responseCounts(frame(fixture("responseWire")));
        assertEquals(1,result.viableBottles());assertEquals(1,result.partialBottles());
        assertFalse(result.toString().contains("synthetic-record"));
    }
    @Test public void numericDsidUsesItsExactDecimalFormForCloudKitAuthentication()throws Exception {
        int[] calls={0};
        try(var account=account()) {
            var result=AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,http,body)->{
                return switch(calls[0]++) {
                    case 0 -> delegate(1234567890123456L);
                    case 1 -> {assertEquals("1234567890123456:synthetic-mme-token",basic(http));yield container("https://gateway.icloud.com/code");}
                    case 2 -> new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                    case 3 -> records();
                    default -> throw new AssertionError("Unexpected request");
                };
            });
            assertEquals(1,result.recoverableRecords());assertEquals(4,calls[0]);
        }
    }
    @Test public void delegateRequestIdIsFreshWhileDeviceProofIdentityStaysStable()throws Exception {
        // AALoginDelegatesRequest on iOS 17.1.1 replaces client-id for every request.
        Set<String> clientIds=new HashSet<>();
        try(var account=account()) {
            for(int attempt=0;attempt<2;attempt++) {
                int[] calls={0};
                AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,http,body)->{
                    assertEquals(DEVICE,http.get("X-Mme-Device-Id"));
                    return switch(calls[0]++) {
                        case 0 -> {
                            String id=(String)AppleAuthenticationPlist.decode(body).get("client-id");
                            UUID.fromString(id);assertEquals(id.toUpperCase(Locale.ROOT),id);assertNotEquals(DEVICE,id);assertTrue(clientIds.add(id));yield delegate();
                        }
                        case 1 -> container("https://gateway.icloud.com/code");
                        case 2 -> new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                        case 3 -> records();
                        default -> throw new AssertionError("Unexpected request");
                    };
                });
            }
        }
        assertEquals(2,clientIds.size());
    }
    @Test public void readsFourFixedStagesAndJoinsEscrowOnLabelRatherThanBottleId()throws Exception {
        try(var account=account()) {
            byte[] before=account.encode();int[] calls={0},proofReads={0};List<byte[]> bodies=new ArrayList<>();
            var result=AppleTrustRecoveryRead.check(account,()->{proofReads[0]++;return headers();},(url,http,body)->{
                bodies.add(body);
                switch(calls[0]++) {
                    case 0 -> {
                        assertEquals("https://setup.icloud.com/setup/iosbuddy/loginDelegates",url);
                        var values=AppleAuthenticationPlist.decode(body);assertEquals("synthetic-pet",values.get("password"));
                        assertEquals(Set.of("com.apple.mobileme"),((Map<?,?>)values.get("delegates")).keySet());
                        assertEquals("synthetic@example.invalid:synthetic-pet",basic(http));return delegate();
                    }
                    case 1 -> {
                        assertTrue(url.endsWith("ckAppInit?container=com.apple.security.keychain"));
                        assertEquals("synthetic-dsid:synthetic-mme-token",basic(http));
                        assertEquals("synthetic-cloud-token",http.get("x-cloudkit-authtoken"));
                        assertEquals(0,body.length);return container("https://gateway.icloud.com/code");
                    }
                    case 2 -> {
                        assertEquals("https://gateway.icloud.com/code/api/client/code/invoke",url);
                        assertFalse(http.containsKey("Authorization"));assertEquals("synthetic-cloud-token",http.get("x-cloudkit-authtoken"));
                        assertEquals("gzip",http.get("Content-Encoding"));
                        try(var input=new GZIPInputStream(new ByteArrayInputStream(body))) {
                            byte[] decoded=input.readAllBytes();assertFalse(new String(decoded,StandardCharsets.ISO_8859_1).contains("synthetic-pet"));
                            var framed=new ByteArrayInputStream(decoded);long size=readVarint(framed);assertEquals(framed.available(),size);
                            var request=fields(framed.readAllBytes());assertEquals(1101L,fields((byte[])request.get(2)).get(2));
                            assertEquals("fetchViableBottles",text(fields((byte[])request.get(1101)).get(2)));
                        }
                        return new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                    }
                    case 3 -> {
                        assertEquals("https://p12-escrowproxy.icloud.com:443/escrowproxy/api/get_records",url);
                        assertEquals("synthetic@example.invalid:synthetic-pet",basic(http));
                        var values=AppleAuthenticationPlist.decode(body);assertEquals("GETRECORDS",values.get("command"));
                        assertEquals("com.apple.securebackup.record",values.get("label"));
                        assertFalse(values.containsKey("passcode"));assertFalse(values.containsKey("respBlob"));return records();
                    }
                    default -> throw new AssertionError("Unexpected extra request");
                }
            });
            assertEquals(new AppleTrustRecoveryRead.Result(1,1,2,1,0),result);assertEquals(4,calls[0]);assertEquals(4,proofReads[0]);
            assertArrayEquals(before,account.encode());
            for(byte[] body:bodies)assertArrayEquals(new byte[body.length],body);
        }
    }
    @Test public void httpRefusalPreservesStageAndDoesNotRetryOrChangeStoredAccount()throws Exception {
        for(int failAt=0;failAt<4;failAt++) {
            final int chosen=failAt;int[] calls={0};
            try(var account=account()) {
                byte[] before=account.encode();
                var failure=assertThrows(AppleTrustRecoveryRead.Failure.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->{
                    int call=calls[0]++;if(call==chosen)return new AppleAuthenticationClient.Reply(401,new byte[0]);
                    return call==0?delegate():call==1?container("https://gateway.icloud.com/code"):new AppleAuthenticationClient.Reply(200,frame(fixture("responseWire")));
                }));
                assertEquals(AppleTrustRecoveryRead.Stage.values()[chosen],failure.stage);assertEquals(401,failure.httpStatus);
                assertEquals(chosen+1,calls[0]);assertArrayEquals(before,account.encode());
            }
        }
    }
    @Test public void delegateLogicalRefusalDoesNotFallThroughToCloudKit()throws Exception {
        try(var account=account()) {
            int[] calls={0};var failure=assertThrows(AppleTrustRecoveryRead.Failure.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->{
                calls[0]++;return plist(Map.of("status",7L,"localizedError","synthetic-sensitive-server-text"));
            }));
            assertEquals(AppleTrustRecoveryRead.Stage.DELEGATE,failure.stage);assertEquals(Long.valueOf(7),failure.serverCode);
            assertEquals(AppleTrustRecoveryRead.Kind.REFUSED,failure.kind);
            assertFalse(failure.toString().contains("synthetic-sensitive"));assertEquals(1,calls[0]);
        }
    }
    @Test public void localIoFailureRetainsExceptionClassWithoutCallingItAnAppleRefusal()throws Exception {
        try(var account=account()) {
            int[] calls={0};var failure=assertThrows(AppleTrustRecoveryRead.Failure.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->{
                calls[0]++;throw new java.net.SocketTimeoutException("private-token-and-host-must-not-survive");
            }));
            assertEquals(AppleTrustRecoveryRead.Kind.IO,failure.kind);assertEquals("SocketTimeoutException",failure.exceptionClass);
            assertEquals(0,failure.httpStatus);assertNull(failure.serverCode);assertNull(failure.getCause());
            assertEquals("NONE",failure.responseFormat);assertEquals(1,calls[0]);
            assertFalse(failure.toString().contains("private-token"));
        }
    }
    @Test public void missingTokenPreservesSuccessfulHttpAndExactExpectedFieldWithoutResponseContents()throws Exception {
        try(var account=account()) {
            var failure=assertThrows(AppleTrustRecoveryRead.Failure.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->
                    plist(Map.of("status",0L,"dsid","private-owner-id","delegates",Map.of("com.apple.mobileme",Map.of("status",0L,
                            "service-data",Map.of("tokens",Map.of("mmeAuthToken","private-owner-token"))))))));
            assertEquals(AppleTrustRecoveryRead.Kind.RESPONSE,failure.kind);assertEquals(200,failure.httpStatus);
            assertEquals("cloudKitToken",failure.field);assertEquals("SchemaError",failure.exceptionClass);assertEquals("XML",failure.responseFormat);
            assertTrue(failure.responseBytes>0);assertNull(failure.serverCode);assertNull(failure.getCause());
            assertFalse(failure.toString().contains("private-owner"));
        }
    }
    @Test public void unsupportedResponseFormatPreservesHttpStatusAndOnlyItsFormatAndSize()throws Exception {
        for(String body:List.of("{\"private-owner\":\"private-token\"}","<html>private-owner</html>")) {
            try(var account=account()) {
                var failure=assertThrows(AppleTrustRecoveryRead.Failure.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->
                        new AppleAuthenticationClient.Reply(200,body.getBytes(StandardCharsets.UTF_8))));
                assertEquals(AppleTrustRecoveryRead.Kind.RESPONSE,failure.kind);assertEquals(200,failure.httpStatus);
                assertEquals("plist",failure.field);assertEquals(body.startsWith("{")?"JSON":"HTML",failure.responseFormat);
                assertEquals(body.length(),failure.responseBytes);assertNull(failure.getCause());
                assertFalse(failure.toString().contains("private-owner"));
            }
        }
    }
    @Test public void refusesForeignOrAmbiguousDestinationsBeforeSendingCredentials()throws Exception {
        for(String url:List.of("http://gateway.icloud.com/","https://gateway.icloud.com.evil.invalid/","https://u:p@gateway.icloud.com/",
                "https://gateway.icloud.com:8443/","https://gateway.icloud.com/?url=x","https://gateway.icloud.com/#x","https://gsa.apple.com/"))
            assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.codeGateway(url));
        for(String url:List.of("https://gateway.icloud.com/","https://p12-ckdatabase.icloud.com.evil.invalid/","http://p12-ckdatabase.icloud.com/"))
            assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.partition(url));
        assertEquals("12",AppleTrustRecoveryRead.partition("https://p12-ckdatabase.icloud.com/private"));
        try(var account=account()) {
            int[] calls={0};assertThrows(IOException.class,()->AppleTrustRecoveryRead.check(account,AppleTrustRecoveryReadTest::headers,(url,h,b)->{
                return calls[0]++==0?delegate():container("https://evil.invalid/code");
            }));assertEquals(2,calls[0]);
        }
    }
    @Test public void malformedOrTruncatedCloudKitRepliesNeverBecomeEmptySuccess()throws Exception {
        byte[] nativeResponse=frame(fixture("responseWire"));
        for(int size=0;size<nativeResponse.length;size++) {
            byte[] truncated=Arrays.copyOf(nativeResponse,size);
            assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(truncated));
        }
        var values=fields(fixture("responseWire"));
        values.put(3,new byte[]{8,2});assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(frame(encode(values))));
        values.put(3,new byte[]{8,1});values.put(2,new byte[]{16,1});
        assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(frame(encode(values))));
        assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(new byte[2*1024*1024+1]));
    }
    @Test public void duplicateViableRecordLabelsAndWrongWireTypesAreRejected()throws Exception {
        var values=fields(fixture("responseWire"));var function=fields((byte[])values.get(1101));
        var viable=fields((byte[])function.get(1));byte[] entry=encode(Map.of(1,viable.get(1)));
        byte[] repeated=new byte[entry.length*2];System.arraycopy(entry,0,repeated,0,entry.length);System.arraycopy(entry,0,repeated,entry.length,entry.length);
        function.put(1,repeated);values.put(1101,encode(function));
        assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(frame(encode(values))));
        values.put(3,new byte[]{9,1,0,0,0,0,0,0,0});
        assertThrows(IllegalArgumentException.class,()->AppleTrustRecoveryRead.responseCounts(frame(encode(values))));
    }
    private static String basic(Map<String,String> headers){return new String(Base64.getDecoder().decode(headers.get("Authorization").substring(6)),StandardCharsets.UTF_8);}
    private static String text(Object value){return new String((byte[])value,StandardCharsets.UTF_8);}
    private static void equalFields(Map<Integer,Object> expected,Map<Integer,Object> actual){assertEquals(expected.keySet(),actual.keySet());for(int key:expected.keySet())if(expected.get(key) instanceof byte[] bytes)assertArrayEquals("field "+key,bytes,(byte[])actual.get(key));else assertEquals(expected.get(key),actual.get(key));}
    private static Map<Integer,Object> fields(byte[] bytes)throws IOException {
        var result=new LinkedHashMap<Integer,Object>();var input=new ByteArrayInputStream(bytes);
        while(input.available()>0){long tag=readVarint(input);Object value=(tag&7)==0?readVarint(input):input.readNBytes((int)readVarint(input));result.put((int)(tag>>>3),value);}return result;
    }
    private static long readVarint(InputStream input)throws IOException{long value=0;for(int shift=0;shift<64;shift+=7){int next=input.read();if(next<0)throw new EOFException();value|=(long)(next&127)<<shift;if((next&128)==0)return value;}throw new IOException();}
    private static void varint(ByteArrayOutputStream out,long value){do{int next=(int)value&127;value>>>=7;out.write(next|(value!=0?128:0));}while(value!=0);}
    private static byte[] encode(Map<Integer,Object> values){var out=new ByteArrayOutputStream();for(var entry:values.entrySet())if(entry.getValue() instanceof byte[] bytes){varint(out,((long)entry.getKey()<<3)|2);varint(out,bytes.length);out.writeBytes(bytes);}else{varint(out,(long)entry.getKey()<<3);varint(out,((Number)entry.getValue()).longValue());}return out.toByteArray();}
}
