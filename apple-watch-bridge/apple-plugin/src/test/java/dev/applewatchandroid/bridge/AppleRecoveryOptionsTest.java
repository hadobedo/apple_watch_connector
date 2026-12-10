package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.io.ByteArrayOutputStream;
import java.util.*;
import static org.junit.Assert.*;

public class AppleRecoveryOptionsTest {
    @SuppressWarnings("unchecked") static Map<String,Object> fixture()throws Exception {
        try(var input=AppleRecoveryOptionsTest.class.getResourceAsStream("/accounts/escrow-bottle-python.json")) {
            return ((List<Map<String,Object>>)BoundedJson.decode(input.readAllBytes(),1024*1024)).get(0);
        }
    }
    static byte[] bytes(Map<String,Object> f,String key){return HexFormat.of().parseHex((String)f.get(key));}
    static byte[] functionReply(byte[] payload) {
        byte[] message=new AppleKeychainWire().data(3,new AppleKeychainWire().number(1,1).bytes())
                .data(2,new AppleKeychainWire().number(2,1101).bytes()).data(1101,new AppleKeychainWire().data(1,payload).bytes()).bytes();
        var framed=new ByteArrayOutputStream();AppleKeychainWire.varint(framed,message.length);framed.writeBytes(message);return framed.toByteArray();
    }
    static byte[] viable(Map<String,Object> f) {
        byte[] entry=new AppleKeychainWire().text(1,"synthetic-record").data(2,bytes(f,"good")).bytes();
        return functionReply(new AppleKeychainWire().data(1,entry).bytes());
    }
    static byte[] listing(String bottleId) {
        byte[] metadata=AppleBinaryPropertyList.encode(Map.of("bottleID",bottleId,"ClientMetadata",Map.of("device_name","Synthetic\n phone","device_model","SyntheticPhone1,1"),"com.apple.securebackup.timestamp","2026-01-01 12:30:45"));
        return AppleAuthenticationPlist.encode(Map.of("success",true,"metadataList",List.of(Map.of("label","synthetic-record","metadata",Base64.getEncoder().encodeToString(metadata)))));
    }
    @Test public void choicesAreBoundToViabilityAndBottleUuidWhileDisplayExcludesIdentifiers()throws Exception {
        var f=fixture();var options=AppleRecoveryOptions.read(viable(f),listing((String)f.get("bottleId")));
        try {
            assertEquals(1,options.size());var option=options.get(0);assertEquals(List.of(f.get("peerId")),option.peerIds);
            var display=option.display("synthetic-opaque-id");assertEquals(Set.of("id","name","model","time"),display.keySet());
            assertEquals("Synthetic phone",display.get("name"));assertFalse(display.values().contains(f.get("peerId")));assertFalse(display.values().contains(f.get("bottleId")));assertFalse(display.values().contains("synthetic-record"));
        }finally{options.forEach(AppleRecoveryOptions.Option::close);}
    }
    @Test public void mismatchedBottleAndUndescribedViabilityCannotBeOffered()throws Exception {
        var f=fixture();assertThrows(IllegalArgumentException.class,()->AppleRecoveryOptions.read(viable(f),listing("synthetic-other-bottle")));
        byte[] empty=AppleAuthenticationPlist.encode(Map.of("success",true,"metadataList",List.of()));
        assertThrows(IllegalArgumentException.class,()->AppleRecoveryOptions.read(viable(f),empty));
    }
}
