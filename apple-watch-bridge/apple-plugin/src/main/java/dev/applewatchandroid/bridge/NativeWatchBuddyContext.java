package dev.applewatchandroid.bridge;

import java.util.*;

/** Fresh native Watch inputs for the phone-side proxied AuthKit exchange. */
final class NativeWatchBuddyContext implements AutoCloseable {
    private final String pair,epoch,device,profile,request=UUID.randomUUID().toString().toUpperCase(Locale.ROOT);
    private String machine,otp,routing;
    private long deadline;

    private NativeWatchBuddyContext(String pair,String epoch,String device,String profile,String machine,String otp,String routing,long deadline) {
        this.pair=pair;this.epoch=epoch;this.device=device;this.profile=profile;
        this.machine=machine;this.otp=otp;this.routing=routing;this.deadline=deadline;
    }
    static NativeWatchBuddyContext read(byte[] targetBytes,byte[] proofBytes,String pair,String epoch,
            String targetRequest,String proofRequest,long wall,long elapsed) {
        Object target=null,proof=null,archive=null;
        try {
            if(targetBytes==null || proofBytes==null || targetBytes.length>64*1024 || proofBytes.length>64*1024)throw invalid();
            target=AppleBinaryPropertyList.decode(targetBytes);proof=AppleBinaryPropertyList.decode(proofBytes);
            long expiry=Math.min(scope(target,pair,epoch,targetRequest,wall),scope(proof,pair,epoch,proofRequest,wall));
            var record=(Map<?,?>)target;
            if(!(record.get("fields") instanceof Map<?,?> fields) || !(record.get("software") instanceof Map<?,?> software))throw invalid();
            String device=text(fields.get("UDID"),128),model=text(fields.get("productType"),64);
            String name=text(software.get("systemName"),64),version=text(software.get("systemVersion"),32),build=text(software.get("buildVersion"),32);
            if(!device.matches("[A-Fa-f0-9-]{16,128}") || !model.matches("Watch[0-9]{1,3},[0-9]{1,3}")
                    || !name.matches("[A-Za-z ]{1,64}") || !version.matches("10(?:\\.[0-9]{1,3}){1,3}")
                    || !build.matches("[0-9]{1,3}[A-Z][0-9]{1,6}[a-z]?"))throw invalid();
            if(!(((Map<?,?>)proof).get("proof") instanceof byte[] bytes) || !NativeAnisetteRead.proof(bytes))throw invalid();
            archive=AppleBinaryPropertyList.decode(bytes);
            var root=(Map<?,?>)archive;var objects=(List<?>)root.get("$objects");
            var data=(Map<?,?>)value(objects,((Map<?,?>)root.get("$top")).get("root"));
            String machine=text(value(objects,data.get("_machineID")),16*1024),otp=text(value(objects,data.get("_oneTimePassword")),16*1024);
            if(!(value(objects,data.get("_routingInfo")) instanceof Number number) || number.longValue()<0)throw invalid();
            // watchOS 10's account plugin serializes AKDevice.currentDevice in accountsd (bundle version 113).
            String profile="<"+model+"> <"+name+";"+version+";"+build+"> <com.apple.AuthKit/1 (com.apple.accountsd/113)>";
            return new NativeWatchBuddyContext(pair,epoch,device,profile,machine,otp,Long.toString(number.longValue()),elapsed+expiry-wall);
        } finally {
            IdsMessageProtectionIdentity.wipeValues(target);IdsMessageProtectionIdentity.wipeValues(proof);IdsMessageProtectionIdentity.wipeValues(archive);
            if(targetBytes!=null)Arrays.fill(targetBytes,(byte)0);if(proofBytes!=null)Arrays.fill(proofBytes,(byte)0);
        }
    }
    Map<String,String> headers(Map<String,String> host,long now) {
        requireFresh(now);var result=new LinkedHashMap<>(host);
        result.put("X-Mme-Proxied-Device-Id",device);result.put("X-MMe-Proxied-Client-Info",profile);
        result.put("X-Apple-I-Proxied-MD-M",machine);result.put("X-Apple-I-Proxied-MD",otp);
        result.put("X-Apple-I-Proxied-MD-RINFO",routing);result.put("X-Apple-I-Auth-Type","0");
        result.put("X-Apple-I-Request-UUID",request);return result;
    }
    void clientData(Map<String,Object> data,long now) {
        requireFresh(now);
        // AuthKit puts the proxied machine identity/UDID in CPD; OTP, routing and profile are HTTP headers.
        for(String name:List.of("X-Apple-I-Proxied-MD","X-Apple-I-Proxied-MD-RINFO","X-MMe-Proxied-Client-Info","X-Apple-I-Auth-Type"))data.remove(name);
        data.put("X-Apple-I-Proxied-MD-M",machine);data.put("X-Mme-Proxied-Device-Id",device);
        data.put("X-Apple-I-Request-UUID",request);data.put("at",0L);
    }
    void refresh(NativeWatchBuddyContext next,long now) {
        next.requireFresh(now);
        if(!pair.equals(next.pair) || !epoch.equals(next.epoch) || !device.equals(next.device) || !profile.equals(next.profile))throw invalid();
        machine=next.machine;otp=next.otp;routing=next.routing;deadline=next.deadline;
    }
    private void requireFresh(long now){if(machine==null || now>=deadline)throw new IllegalStateException("Watch authentication context expired");}
    private static long scope(Object value,String pair,String epoch,String request,long now) {
        if(!(value instanceof Map<?,?> map) || !Long.valueOf(1).equals(map.get("version"))
                || pair==null || epoch==null || request==null || !pair.equals(map.get("pair"))
                || !epoch.equals(map.get("epoch")) || !request.equals(map.get("request"))
                || !(map.get("expiresAt") instanceof Long expiry) || expiry<=now || expiry-now>120_000)throw invalid();
        return expiry;
    }
    private static Object value(List<?> objects,Object reference) {
        if(!(reference instanceof AppleBinaryPropertyList.Uid uid) || uid.value()<1 || uid.value()>=objects.size())throw invalid();
        return objects.get(uid.value());
    }
    private static String text(Object value,int max) {
        if(!(value instanceof String s) || s.isBlank() || s.length()>max || s.chars().anyMatch(c->c<32 || c>126))throw invalid();return s;
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Watch authentication context");}
    public void close(){machine=otp=routing=null;deadline=0;}
    @Override public String toString(){return "NativeWatchBuddyContext[valuesRedacted=true]";}
}
