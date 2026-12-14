package com.shadownetx;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class MemberTest {
    @Test void userOneIsOwner() {
        Member member = Member.of(1);
        assertEquals("OWNER", member.role());
        assertTrue(member.canManageAccounts());
    }

    @Test void everyoneElseIsRegularMember() {
        Member member = Member.of(2);
        assertEquals("MEMBER", member.role());
        assertFalse(member.canManageAccounts());
    }
}
