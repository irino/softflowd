/** @file softflowd_collector.h
 * @brief The collector, built as softflowd_collector and as softflowd --collector.
 */
#ifndef SOFTFLOWD_COLLECTOR_H
#define SOFTFLOWD_COLLECTOR_H

/** Runs the collector with its own command line; returns the exit status. */
int
collector_main (int argc, char **argv);

#endif /* SOFTFLOWD_COLLECTOR_H */
