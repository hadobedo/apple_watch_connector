package dev.applewatchandroid.bridge;

import java.util.UUID;

/** Verified reference profiles, selected by protocol evidence rather than Watch model. */
enum CompanionProtocolProfile {
    // watchOS 6-7 (e.g. 7.6.2 18U80): iOS 26.6 NanoRegistry EOL anchors place watchOS 6.3 at 14
    // and 8.8.1 at 18; wos762 identityservicesd (0x30f790, 0x216114) uses serviceMin >= 3 and <=
    // checks, lacks capability bit 0x800, and ignores unknown control message 0x0d (DirectMsgInfo).
    IOS_LEGACY_S3_PRE_8(6, "26.6", "23G71", 13, 26, 17),
    IOS_LEGACY_S3(1, "26.6", "23G71", 17, 26, 17),
    // iOS 26.2 23C54: NR systemVersions init 0x1afb0..0x1b004 (min=24, max=25);
    // IDS didConnectControlChannel 0x1002cc130..0x1002cc21c (control="5", cap=0x3ff, serviceMin=31).
    IOS_26_2(5, "26.2", "23C54", 24, 25, 31),
    IOS_26_6(2, "26.6", "23G71", 25, 26, 32),
    // iOS 27.0.1 24A446: NR systemVersions init 0x23d2de2a4;
    // IDS didConnectControlChannel 0x1006fef34 (control=5, service minimum NSNumber=40).
    IOS_27_0_1(3, "27.0.1", "24A446", 26, 27, 40),
    /**
     * iPhone 13 Pro ({@code iPhone14,2}, {@code D63AP}, t8110) on iOS 17.1.1 / 21B91, the phone
     * generation paired with a watchOS 10.1.1 {@code Watch5,10} (pairingCompatibilityVersion 21,
     * chipID 0x8006). Service minimum 17: iOS 17.1.1 identityservicesd
     * {@code didConnectControlChannelForDeviceConnectionInfo:} NSNumber at 0x100869f78.
     *
     * <p>Never chosen by {@link #forPeerMaximum}: Watches with maximum 17..22 keep
     * {@link #IOS_LEGACY_S3}. It is only used when a pairing record pins it, which is the
     * case for Strategy 3 pairs created by the watchOS 10 fork, whose Watch was set up against
     * this identity and the advertised 1..21 window.</p>
     */
    IOS_17_1_1(4, "17.1.1", "21B91", 1, 21, 17,
            "iPhone14,2", "D63AP", 0x8110L, "iPhone 13 Pro");

    /** Stable wire ID persisted by {@link PairingSessionRecord}; never reuse a value. */
    final int wireId;
    final String version, build;
    final int minimum, maximum, serviceMinimum;
    /** NanoRegistry {@code productType}/{@code hwModelStr}/{@code chipID}/{@code marketingProductName}. */
    final String model, hwModel, marketingName;
    final long chipId;

    CompanionProtocolProfile(int wireId, String version, String build, int minimum, int maximum, int serviceMinimum) {
        this(wireId, version, build, minimum, maximum, serviceMinimum,
                IosCompanionProfile26_6.MODEL, IosCompanionProfile26_6.HW_MODEL_STRING,
                IosCompanionProfile26_6.CHIP_ID, IosCompanionProfile26_6.MARKETING_PRODUCT_NAME);
    }
    CompanionProtocolProfile(int wireId, String version, String build, int minimum, int maximum, int serviceMinimum,
            String model, String hwModel, long chipId, String marketingName) {
        this.wireId = wireId; this.version = version; this.build = build; this.minimum = minimum;
        this.maximum = maximum; this.serviceMinimum = serviceMinimum;
        this.model = model; this.hwModel = hwModel; this.chipId = chipId; this.marketingName = marketingName;
    }
    static CompanionProtocolProfile forPeerMaximum(int maximum) {
        if (maximum >= 13 && maximum <= 16) return IOS_LEGACY_S3_PRE_8;
        if (maximum >= 17 && maximum <= 22) return IOS_LEGACY_S3;
        if (maximum == 24) return IOS_26_2;
        if (maximum == 25) return IOS_26_6;
        if (maximum == 26 || maximum == 27) return IOS_27_0_1;
        throw new IllegalArgumentException("No verified companion protocol profile for the observed Watch version");
    }
    /** Returns the profile persisted under {@code wireId}, or {@code null} if unknown. */
    static CompanionProtocolProfile fromWireId(int wireId) {
        for (CompanionProtocolProfile profile : values()) {
            if (profile.wireId == wireId) return profile;
        }
        return null;
    }
    boolean accepts(int peer) { return peer >= minimum && peer <= maximum; }
    /** watchOS 6-10 / Strategy 3 peers (max 13..22) use resumable bulletin image transfers and may alias acks. */
    boolean usesCompatibility21Bulletins() { return this == IOS_LEGACY_S3 || this == IOS_LEGACY_S3_PRE_8; }
    boolean supportsDirectMsgInfo() { return this != IOS_LEGACY_S3_PRE_8; }

    /**
     * watchOS 10.1.1 21S71 NRRemoteObject correlates its own NanoRegistry
     * replies; its send options never set IDSSendMessageOptionExpectsPeerResponseKey.
     * A Class-C PropertyRequest is therefore one-way on the IDS envelope (only the
     * Class-D ping still expects a peer response). Verified only for the pinned
     * iOS 17.1.1 identity that the fork used with that Watch.
     */
    boolean nanoRegistrySelfCorrelatesReplies() { return this == IOS_17_1_1; }
    IdsControlChannelCodec.HelloMessage hello(UUID instance, UUID device, boolean direct) {
        var legacy = IosCompanionProfile26_6.hello(instance, device, false, direct && supportsDirectMsgInfo(), true);
        try {
            return new IdsControlChannelCodec.HelloMessage(legacy.controlChannelVersion, legacy.productName,
                    version, build, model, maximum, minimum, maximum, instance, device,
                    legacy.capabilityFlags, serviceMinimum);
        } finally { legacy.destroy(); }
    }
    NormalLinkLocalDeviceProfile normalLink(String identifier) {
        return new NormalLinkLocalDeviceProfile(IosCompanionProfile26_6.DEVICE_NAME, build,
                IosCompanionProfile26_6.wireIdsDeviceIdentifier(identifier), ApplePairingNotifyPayloads.COMPANION_DEVICE_TYPE, true, true);
    }
    java.util.Map<String, String> idsPrivateDeviceData(String identifier) {
        var data = new java.util.LinkedHashMap<>(IosCompanionProfile26_6.idsPrivateDeviceData(identifier));
        data.put("pv", version); data.put("pb", build);
        return java.util.Collections.unmodifiableMap(data);
    }
    String[] capabilities() {
        // IOS_17_1_1: the 26.6 set is a superset that the watchOS 10.1.1 reference Watch accepted
        // throughout setup and reconnect; the iOS 17.1.1 getter list has not been extracted.
        if (this == IOS_26_2 || this == IOS_26_6 || this == IOS_LEGACY_S3 || this == IOS_LEGACY_S3_PRE_8
                || this == IOS_17_1_1) {
            return PhoneCapabilityUuids26_6.VALUES.clone();
        }
        var values = new java.util.LinkedHashSet<>(java.util.List.of(PhoneCapabilityUuids26_6.VALUES));
        // Removed from 24A446 NRLocalPropertyMonitor getter; three new unconditional entries.
        values.remove("282f1ee6-a144-4106-affb-2bdb5b59fd0d");
        values.remove("b4c9f855-8bbe-5bd6-81ce-0a24d8e4aa74");
        values.add("6f13ff03-6511-4180-bbf3-4c231c10d458");
        values.add("3b512c1e-f8d5-4fe7-b109-1ad8ef7f924d");
        values.add("a781cb9f-7992-4ee7-a6ba-723b6fb0b65e");
        // Do not invent the new AllDayHeartRate/AudioIntelligence feature-gate results.
        return values.toArray(String[]::new);
    }
}
