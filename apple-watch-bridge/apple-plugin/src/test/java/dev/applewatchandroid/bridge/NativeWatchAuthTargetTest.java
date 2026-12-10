package dev.applewatchandroid.bridge;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeWatchAuthTargetTest {
    private NanoRegistryPropertyCodec.Property text(String key,String value) {
        return new NanoRegistryPropertyCodec.Property(key,NanoRegistryPropertyCodec.PropertyValue.string(value));
    }
    @Test public void onlyHardwareStringsAreCollectedAndDiagnosticsNeverFormatTheirValues() {
        var result=NativeWatchAuthTarget.observe(List.of(text("UDID","synthetic-private-device"),text("serialNumber","synthetic-private-serial"),
                text("productType","Watch-test"),text("systemVersion","10-test"),text("systemBuildVersion","synthetic-build"),
                text("deviceName","synthetic-owner-name"),text("appleID","synthetic-owner-account")));
        assertEquals(Set.of("UDID","serialNumber","productType","systemVersion","buildVersion"),result.fields().keySet());
        assertEquals("synthetic-private-device",result.fields().get("UDID"));assertEquals(7,result.propertyNames().size());
        assertFalse(result.toString().contains("synthetic"));assertThrows(UnsupportedOperationException.class,()->result.fields().clear());
    }
    @Test public void missingWronglyTypedAndControlCharacterFieldsDoNotCreateHardwareIdentity() {
        var result=NativeWatchAuthTarget.observe(List.of(new NanoRegistryPropertyCodec.Property("UDID",null),
                new NanoRegistryPropertyCodec.Property("serialNumber",NanoRegistryPropertyCodec.PropertyValue.data(new byte[]{1,2})),
                text("productType",""),text("systemVersion","synthetic\nvalue")));
        assertTrue(result.fields().isEmpty());
    }
    @Test public void conflictingBuildAliasesAreRefusedInsteadOfChoosingOne() {
        assertThrows(IllegalArgumentException.class,()->NativeWatchAuthTarget.observe(List.of(text("buildVersion","first"),text("systemBuildVersion","second"))));
        assertEquals(Map.of("buildVersion","same"),NativeWatchAuthTarget.observe(List.of(text("buildVersion","same"),text("systemBuildVersion","same"))).fields());
    }
    @Test public void wireSoftwareFieldsRetainTheirNamesWithoutInventingSystemAliases() {
        var result=NativeWatchAuthTarget.observe(List.of(text("marketingVersion","10.1"),text("buildString","21S71"),
                text("systemName","Watch OS"),text("deviceName","synthetic-owner")));
        assertEquals(Map.of("marketingVersion","10.1","buildString","21S71","systemName","Watch OS"),result.fields());
        assertFalse(result.fields().containsKey("systemVersion"));assertFalse(result.fields().containsKey("buildVersion"));
    }
    @Test public void nativeAsciiDataRepresentationPreservesOnlyAllowlistedHardwareText() {
        var result=NativeWatchAuthTarget.observe(List.of(
                new NanoRegistryPropertyCodec.Property("serialNumber",NanoRegistryPropertyCodec.PropertyValue.data("synthetic-private-serial".getBytes(java.nio.charset.StandardCharsets.US_ASCII))),
                new NanoRegistryPropertyCodec.Property("UDID",NanoRegistryPropertyCodec.PropertyValue.data(new byte[]{1,2,3})),
                new NanoRegistryPropertyCodec.Property("deviceName",NanoRegistryPropertyCodec.PropertyValue.data("synthetic-owner".getBytes(java.nio.charset.StandardCharsets.US_ASCII)))));
        assertEquals(Map.of("serialNumber","synthetic-private-serial"),result.fields());
        assertFalse(result.toString().contains("synthetic"));
    }
}
