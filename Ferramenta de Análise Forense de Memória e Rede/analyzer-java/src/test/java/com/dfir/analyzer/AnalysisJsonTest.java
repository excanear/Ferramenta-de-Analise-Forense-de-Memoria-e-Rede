package com.dfir.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

public class AnalysisJsonTest {
    private static PackageReader.Result open(String json) {
        return new PackageReader.Result(json.getBytes(StandardCharsets.UTF_8), 2, PackageReader.Protection.NONE, PackageReader.Signature.ABSENT, null, null);
    }

    @Test
    void linksFindingsToEvidence() {
        String json = AnalysisJson.toJson(AnalysisJson.analyze(open("{\"TimestampUtc\":\"2026-12-31T15:00:00Z\",\"SystemInfo\":{\"Hostname\":\"PÇ <b>\"},"
                + "\"Limitations\":[],\"Processes\":[{\"Pid\":7,\"Name\":\"a.exe\",\"Path\":\"C:\\\\x\\\\a.exe\",\"SignatureStatus\":\"NotSigned\"}]}"), false));
        JsonObject result = JsonParser.parseString(json).getAsJsonObject();
        JsonObject finding = result.getAsJsonArray("findings").get(0).getAsJsonObject();
        assertEquals(7, finding.get("pid").getAsInt());
        assertEquals("C:\\x\\a.exe", finding.get("file").getAsString());
        JsonObject evidence = result.getAsJsonObject("evidence");
        assertEquals("2026-12-31T15:00:00Z", evidence.get("TimestampUtc").getAsString());
        assertEquals("PÇ <b>", evidence.getAsJsonObject("SystemInfo").get("Hostname").getAsString());
        assertTrue(evidence.getAsJsonArray("Limitations").get(0).getAsString().contains("offline"));
        assertEquals("ABSENT", result.getAsJsonObject("package").get("signature").getAsString());
    }

    @Test
    void failuresAreJsonToo() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertEquals(2, AnalysisJson.run(new String[] {"não-existe.fpkg", "x"}, out));
        assertTrue(JsonParser.parseString(out.toString(StandardCharsets.UTF_8)).getAsJsonObject().get("error").getAsString().contains("não-existe.fpkg"));
        assertEquals(1, AnalysisJson.run(new String[] {"a.fpkg", "x", "--nada"}, new ByteArrayOutputStream()));
    }

    @Test
    void findsTheFileInACommand() {
        List<String[]> cases = List.of(
                new String[] {"\"C:\\Meus Programas\\a.exe\" -x", "C:\\Meus Programas\\a.exe"},
                new String[] {"C:\\Users\\a b\\up.exe -service C:\\b.exe", "C:\\Users\\a b\\up.exe"},
                new String[] {"\\??\\C:\\Temp\\d.exe", "C:\\Temp\\d.exe"},
                new String[] {"%APPDATA%\\x.exe", null},
                new String[] {null, null});
        for (String[] c : cases) assertEquals(c[1], Heuristics.file(c[0]), c[0]);
    }
}
