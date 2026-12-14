package com.shadownetx;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class InvitationManagerTest {
    @Test void keyWorksOnlyOnce() {
        InvitationManager manager = new InvitationManager();
        String code = manager.create(1).get(0).code();
        assertTrue(manager.consume(code));
        assertFalse(manager.consume(code));
    }

    @Test void unknownKeyIsRejected() {
        assertFalse(new InvitationManager().isActive("ABCDEFGH"));
    }

    @Test void countMustBeBetween1And50() {
        InvitationManager manager = new InvitationManager();
        assertThrows(IllegalArgumentException.class, () -> manager.create(0));
        assertThrows(IllegalArgumentException.class, () -> manager.create(51));
    }

    @Test void csvExportThenImportRestoresKeys(@TempDir Path folder) throws Exception {
        InvitationManager first = new InvitationManager();
        List<InvitationManager.Invitation> created = first.create(3);
        Path file = folder.resolve("invites.csv");
        first.exportCsv(file);

        InvitationManager second = new InvitationManager();
        assertEquals(3, second.importCsv(file));
        created.forEach(invite -> assertTrue(second.isActive(invite.code())));
    }

    @Test void usedKeyIsNotImportedAgain(@TempDir Path folder) throws Exception {
        InvitationManager manager = new InvitationManager();
        String code = manager.create(1).get(0).code();
        Path file = folder.resolve("invites.csv");
        manager.exportCsv(file);
        manager.consume(code);
        assertEquals(0, manager.importCsv(file));
    }
}
