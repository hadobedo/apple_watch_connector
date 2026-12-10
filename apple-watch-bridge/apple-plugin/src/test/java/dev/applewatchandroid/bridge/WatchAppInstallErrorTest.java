package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;

public final class WatchAppInstallErrorTest {
    @Test public void retainsDomainAndCodeWithoutRetainingPrivateDescriptions() {
        var error=WatchAppInstallError.inspect(Map.of("ME","MIInstallerErrorDomain/13","MED","private-device-account /private/path"));
        assertEquals("MIInstallerErrorDomain",error.diagnostics().get("domain"));assertEquals(13L,error.diagnostics().get("code"));
        assertFalse(error.developerModeRequired());assertFalse(error.diagnostics().toString().contains("private-device-account"));
    }
    @Test public void identifiesDeveloperModeOnlyFromExplicitFailureWording() {
        for(String text:List.of("Developer Mode is disabled", "DeveloperModeNotEnabled", "Developer Mode disabled", "Developer mode has not been enabled"))
            assertTrue(WatchAppInstallError.inspect(Map.of("MED",text)).developerModeRequired());
        assertFalse(WatchAppInstallError.inspect(Map.of("T",6L,"ER",17L,"MEX","ApplicationVerificationFailed")).developerModeRequired());
        assertFalse(WatchAppInstallError.inspect(Map.of("MED","Enable Developer Mode to run apps")).developerModeRequired());
    }
    @Test public void archiveInspectionIsBoundedAndDoesNotExecuteOrRetainObjects() {
        byte[] data=AppleBinaryPropertyList.encode(Map.of("$objects",List.of("$null","DeveloperModeDisabled",Map.of("NSDescription","private content"))));
        var error=WatchAppInstallError.inspect(Map.of("IE",data));assertTrue(error.developerModeRequired());
        assertEquals(Map.of("developerModeRequired",true),error.diagnostics());
        assertFalse(WatchAppInstallError.inspect(Map.of("IE",new byte[65537])).developerModeRequired());
        assertFalse(WatchAppInstallError.inspect(Map.of("IE",new byte[]{1,2,3})).developerModeRequired());
    }
    @Test public void identifiesFreeProfileSourcePolicyFromNativeDescriptionOrArchive() {
        String description="The bundle being installed with bundle ID dev.example.probe is authorized by a free provisioning profile, but apps validated by those are not allowed to be installed from this source.";
        byte[] archive=AppleBinaryPropertyList.encode(Map.of("$objects",List.of("$null",description)));
        for(var fields:List.of(Map.of("MED",(Object)description),Map.of("IE",(Object)archive))) {
            var reply=new HashMap<String,Object>(fields);reply.put("ME","MIInstallerErrorDomain/111");
            var error=WatchAppInstallError.inspect(reply);
            assertTrue(error.freeProfileSourceRejected());assertFalse(error.developerModeRequired());
            assertEquals(Map.of("domain","MIInstallerErrorDomain","code",111L,"freeProfileSourceRejected",true),error.diagnostics());
            assertFalse(error.diagnostics().toString().contains("dev.example.probe"));
        }
    }
    @Test public void doesNotTreatGenericVerificationErrorsOrFreeProfileMentionsAsSourceRejections() {
        for(var reply:List.of(Map.of("ME","MIInstallerErrorDomain/111"),Map.of("ER",17L,"MEX","ApplicationVerificationFailed"),
                Map.of("MED","This app is authorized by a free provisioning profile"),
                Map.of("MED","This app is not allowed to be installed from this source")))
            assertFalse(WatchAppInstallError.inspect(reply).freeProfileSourceRejected());
    }
}
