/** @file softflowd_collector.h
 * @brief The collector, built as softflowd_collector and as softflowd --collector.
 */
#ifndef SOFTFLOWD_COLLECTOR_H
#define SOFTFLOWD_COLLECTOR_H

#include <stddef.h>
#include <stdint.h>

/** A field of a decoded data record. */
struct collector_field {
  uint16_t type;    /**< Information Element number */
  uint32_t pen;     /**< enterprise number; 0 for the elements of IANA */
  const uint8_t *p; /**< value, inside the datagram */
  size_t len;       /**< its length */
};

/** Given each IPFIX data record; export_time is that of the message. */
typedef void collector_record_fn (void *ctx, uint32_t export_time, const struct collector_field *fields, size_t n);

/** The decoder state: templates and sequence numbers. */
struct decoder;

/** Returns a new decoder that gives the records to fn. */
struct decoder *
collector_decoder_new (collector_record_fn *fn, void *ctx);

/** The sequence gap before the last accepted datagram, or NULL. */
const char *
collector_decoder_gap (const struct decoder *d);

/** Changes the ctx that fn is given. */
void
collector_decoder_set_context (struct decoder *d, void *ctx);

/**
 * Decodes a datagram from address and port. Returns NULL, or why it was
 * discarded; the text is valid until the next call.
 */
const char *
collector_decoder_receive (struct decoder *d, const uint8_t *data, size_t len, const char *address, uint16_t port);

/** Runs the collector with its own command line; returns the exit status. */
int
collector_main (int argc, char **argv);

#endif /* SOFTFLOWD_COLLECTOR_H */
