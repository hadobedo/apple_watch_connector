package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

public final class WatchDeveloperServiceTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();
    @Test public void scopesPrivateServiceAndRelaysOnlyAfterLocalAuthentication() throws Exception {
        Path files=temporary.newFolder().toPath();UUID id=UUID.randomUUID(),epoch=UUID.randomUUID();String pair=UUID.randomUUID().toString();
        byte[] token=new byte[32];Arrays.fill(token,(byte)42);
        Path directory=request(files,id,epoch,pair,token);
        assertThrows(Exception.class,()->WatchDeveloperService.open(files,id,"wrong-pair",epoch));
        assertThrows(Exception.class,()->WatchDeveloperService.open(files,id,pair,UUID.randomUUID()));
        try(var service=WatchDeveloperService.open(files,id,pair,epoch)) {
            assertEquals(Map.of("Type",1L,"UUID",id.toString().toUpperCase(Locale.ROOT),"Port",62078L,"ServiceName",WatchDeveloperService.LOCKDOWN),AppleBinaryPropertyList.decode(service.bootstrap()));
            assertEquals(id,WatchDeveloperService.stream(WatchDeveloperService.connector(id)));
            int port=((Long)((Map<?,?>)AppleBinaryPropertyList.decode(Files.readAllBytes(directory.resolve("endpoint.bplist")))).get("port")).intValue();
            try(var rejected=new Socket("127.0.0.1",port)) {
                rejected.setSoTimeout(2000);rejected.getOutputStream().write(new byte[32]);assertEquals(-1,rejected.getInputStream().read());
            }
            try(var local=new Socket("127.0.0.1",port)) {
                local.setSoTimeout(2000);local.getOutputStream().write(token);service.ready();assertEquals(1,local.getInputStream().read());
                service.receive(new byte[]{4,5,6});assertArrayEquals(new byte[]{4,5,6},local.getInputStream().readNBytes(3));
                local.getOutputStream().write(new byte[]{7,8,9});
                byte[] outgoing=null;long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(2);
                while(outgoing==null && System.nanoTime()<deadline){outgoing=service.next();Thread.yield();}
                assertArrayEquals(new byte[]{7,8,9},outgoing);
            }
        }
        assertFalse(OperationalCommandPolicy.isAllowed(WatchDeveloperService.COMMAND+"not-a-uuid"));
        assertFalse(OperationalCommandPolicy.isAllowed(WatchDeveloperService.COMMAND+id));
    }
    static Path request(Path files,UUID id,UUID epoch,String pair,byte[] token) throws Exception {
        Path directory=files.resolve("watch-developer-services").resolve(id.toString());Files.createDirectories(directory);
        Files.write(directory.resolve("request.bplist"),AppleBinaryPropertyList.encode(Map.of("id",id.toString(),"pair",pair,"epoch",epoch.toString(),
                "expiresAt",System.currentTimeMillis()+60000,"port",62078L,"service",WatchDeveloperService.LOCKDOWN,"token",token)));
        return directory;
    }
    @Test public void rejectsUnknownServicesAndExpiredRequests() throws Exception {
        Path files=temporary.newFolder().toPath();UUID id=UUID.randomUUID(),epoch=UUID.randomUUID();String pair=UUID.randomUUID().toString();
        Path request=request(files,id,epoch,pair,new byte[32]).resolve("request.bplist");
        var original=(Map<String,Object>)AppleBinaryPropertyList.decode(Files.readAllBytes(request));
        for(var change:List.of(Map.of("service",(Object)"com.example.anything"),Map.of("port",(Object)62079L),Map.of("expiresAt",(Object)0L),Map.of("token",(Object)new byte[31]))) {
            var value=new HashMap<String,Object>(original);value.putAll(change);Files.write(request,AppleBinaryPropertyList.encode(value));
            assertThrows(Exception.class,()->WatchDeveloperService.open(files,id,pair,epoch));
        }
    }
    @Test public void largeLocalWritesRemainBackpressuredUntilNativeQueueIsDrained() throws Exception {
        Path files=temporary.newFolder().toPath();UUID id=UUID.randomUUID(),epoch=UUID.randomUUID();String pair=UUID.randomUUID().toString();byte[] token=new byte[32];
        Path directory=request(files,id,epoch,pair,token);
        try(var service=WatchDeveloperService.open(files,id,pair,epoch)) {
            int port=((Long)((Map<?,?>)AppleBinaryPropertyList.decode(Files.readAllBytes(directory.resolve("endpoint.bplist")))).get("port")).intValue();
            try(var socket=new Socket()) {
                socket.setSendBufferSize(32768);socket.connect(new InetSocketAddress("127.0.0.1",port));socket.setSoTimeout(2000);
                socket.getOutputStream().write(token);service.ready();assertEquals(1,socket.getInputStream().read());
                byte[] payload=new byte[1024*1024];Arrays.fill(payload,(byte)42);
                var writer=CompletableFuture.runAsync(()->{try{socket.getOutputStream().write(payload);}catch(java.io.IOException failure){throw new CompletionException(failure);}});
                Thread.sleep(150);assertFalse("Upload must not finish while the bounded native queue is full",writer.isDone());
                int received=0;long deadline=System.nanoTime()+5_000_000_000L;
                while(received<payload.length && System.nanoTime()<deadline) {
                    byte[] chunk=service.next();
                    if(chunk==null){Thread.sleep(1);continue;}
                    for(byte value:chunk)assertEquals(42,value);received+=chunk.length;
                }
                assertEquals(payload.length,received);writer.get(2,TimeUnit.SECONDS);
            }
        }
    }
}
