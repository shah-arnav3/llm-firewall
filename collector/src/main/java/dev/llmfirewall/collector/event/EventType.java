package dev.llmfirewall.collector.event;

/** User-visible activity classes. One exchange yields one or more events, and at least OTHER. */
public enum EventType {
    MESSAGE_SENT,
    REPLY_RECEIVED,
    FILE_UPLOADED,
    OTHER
}
