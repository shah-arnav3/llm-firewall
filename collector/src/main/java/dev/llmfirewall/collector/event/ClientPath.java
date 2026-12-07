package dev.llmfirewall.collector.event;

/** Which desktop path produced a capture. Mirrors proto {@code llmfw.v1.ClientPath}. */
public enum ClientPath { UI, CLAUDE_CODE, VM, UNKNOWN }
