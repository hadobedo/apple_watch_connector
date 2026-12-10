package dev.applewatchandroid.bridge.plugin;

/** Version 1 uses only primitive Bundle values and byte arrays. */
public final class IdsExtension {
    public static final String PERMISSION = "dev.applewatchandroid.bridge.permission.PLUGIN_IPC";
    public static final String BRIDGE = "dev.applewatchandroid.bridge";
    public static final String PACKAGE = "dev.applewatchandroid.bridge.appleplugin";
    public static final String SERVICE = BRIDGE + ".IdsExtensionService";
    public static final String EXTENSION_LIFECYCLE = BRIDGE + ".PluginConnectionService";
    public static final int VERSION = 1;
    public static final int DATA = 0, PROTOBUF = 3, DICTIONARY = 6;
    public static final int MAX_PAYLOAD = 256 * 1024;
    private IdsExtension() {}
}
