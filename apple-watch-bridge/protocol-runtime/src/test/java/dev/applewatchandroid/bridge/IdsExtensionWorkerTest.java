package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.List;
import static org.junit.Assert.*;

public final class IdsExtensionWorkerTest {
    @Test public void registryReadOnlyForwardsRequiredDeviceIdentityFields() {
        var snapshot = new NanoRegistryPropertyCodec.PropertiesChanged(true, List.of(
                new NanoRegistryPropertyCodec.Property("UDID", NanoRegistryPropertyCodec.PropertyValue.string("synthetic-device")),
                new NanoRegistryPropertyCodec.Property("productType", NanoRegistryPropertyCodec.PropertyValue.string("Watch1,1")),
                new NanoRegistryPropertyCodec.Property("serialNumber", NanoRegistryPropertyCodec.PropertyValue.string("synthetic-serial"))), 1.0);
        byte[] filtered = IdsExtensionWorker.registryIdentity(snapshot.protobufType(),
                NanoRegistryPropertyCodec.encodePropertiesChanged(snapshot));
        var received = NanoRegistryPropertyCodec.decodePropertiesChanged(filtered);
        assertEquals(List.of("UDID", "productType"), received.properties.stream().map(value -> value.name).toList());
        assertFalse(received.thisIsAllOfThem);
        assertNull(received.bornOn);
    }
}
