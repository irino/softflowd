/** @file collector_main.c
 * @brief main () of the stand-alone softflowd_collector.
 */
#include "softflowd_collector.h"

/**
 * @brief Run the collector.
 *
 * @param argc Number of arguments.
 * @param argv Arguments.
 * @return The exit status.
 */
int
main (int argc, char **argv) {
  return collector_main (argc, argv);
}
