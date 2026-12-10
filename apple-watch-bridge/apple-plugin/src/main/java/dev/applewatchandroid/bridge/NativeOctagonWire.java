package dev.applewatchandroid.bridge;

import java.io.*;
import java.util.*;

/** Private APK/HAL frames bound to one activated pair and transport epoch. Never journal payloads. */
final class NativeOctagonWire {
    static final String COMMAND="OCTAGON_NATIVE:",EVENT="OCTAGON_NATIVE_RX:";
    record Frame(UUID pair,UUID epoch,UUID message,UUID responseTo,boolean expectsReply,byte[] payload) implements AutoCloseable {
        Frame {if(pair==null||epoch==null||message==null||message.version()!=4||message.variant()!=2||payload==null||payload.length>NativeOctagonPacket.MAX)throw new IllegalArgumentException("Invalid Watch trust frame");payload=payload.clone();}
        @Override public String toString(){return "OctagonWire[valuesRedacted=true]";}
        public void close(){Arrays.fill(payload,(byte)0);}
    }
    static byte[] encode(Frame frame) {
        try(var bytes=new ByteArrayOutputStream();var out=new DataOutputStream(bytes)) {
            out.writeInt(0x41574f54);out.writeByte(1);uuid(out,frame.pair);uuid(out,frame.epoch);uuid(out,frame.message);out.writeBoolean(frame.responseTo!=null);if(frame.responseTo!=null)uuid(out,frame.responseTo);
            out.writeBoolean(frame.expectsReply);out.writeInt(frame.payload.length);out.write(frame.payload);return bytes.toByteArray();
        }catch(IOException impossible){throw new IllegalStateException(impossible);}
    }
    static Frame decode(byte[] bytes) {
        if(bytes==null||bytes.length>NativeOctagonPacket.MAX+80)throw new IllegalArgumentException("Invalid Watch trust frame");
        byte[] payload=null;
        try(var in=new DataInputStream(new ByteArrayInputStream(bytes))) {
            if(in.readInt()!=0x41574f54||in.readUnsignedByte()!=1)throw new IllegalArgumentException("Invalid Watch trust frame");
            UUID pair=uuid(in),epoch=uuid(in),message=uuid(in),response=in.readBoolean()?uuid(in):null;boolean expects=in.readBoolean();int length=in.readInt();
            if(length<1||length>NativeOctagonPacket.MAX||length!=in.available())throw new IllegalArgumentException("Invalid Watch trust frame");payload=in.readNBytes(length);
            return new Frame(pair,epoch,message,response,expects,payload);
        }catch(IOException invalid){throw new IllegalArgumentException("Invalid Watch trust frame");}
        finally{if(payload!=null)Arrays.fill(payload,(byte)0);}
    }
    static boolean matches(String line){return line!=null&&line.startsWith(COMMAND);}
    static Frame command(String line) {
        if(!matches(line)||line.length()>180000)throw new IllegalArgumentException("Invalid Watch trust command");byte[] bytes=null;
        try{bytes=Base64.getDecoder().decode(line.substring(COMMAND.length()));return decode(bytes);}finally{if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    }
    static String command(Frame frame){byte[] bytes=encode(frame);try{return COMMAND+Base64.getEncoder().encodeToString(bytes);}finally{Arrays.fill(bytes,(byte)0);}}
    private static void uuid(DataOutputStream out,UUID value)throws IOException{out.writeLong(value.getMostSignificantBits());out.writeLong(value.getLeastSignificantBits());}
    private static UUID uuid(DataInputStream in)throws IOException{return new UUID(in.readLong(),in.readLong());}
}
