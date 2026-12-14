package com.shadownetx;

/**
 * A thread made by extending Thread (the other way to make a thread besides Runnable).
 * Java runs it when the program ends, even if the owner presses Ctrl+C.
 */
public final class ShutdownMessage extends Thread {
    public ShutdownMessage() {
        super("shadownetx-shutdown");
    }

    @Override
    public void run() {
        System.out.println("ShadowNetX server stopped. Messages were never saved; goodbye.");
    }
}
