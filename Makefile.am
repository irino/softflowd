sbin_PROGRAMS = softflowd softflowctl
noinst_PROGRAMS = softflowd_collector
COMMON = common.h convtime.h treetype.h compat/bsd/sys-tree.h\
  convtime.c compat/bsd/strlcpy.c compat/bsd/strlcat.c compat/bsd/closefrom.c\
  daemon.c
if COMPAT_EXPORT_IS_STATIC_SEPARATE
  STATIC_SEPARATE_SOURCES = compat/netflow9.c compat/netflow1.c
endif
if COMPAT_EXPORT_IS_ENABLED
  STATIC_SOURCES = compat/ipfix.c compat/netflow5.c
else
  EXPORT_SOURCES = export.c export_fixed.c export_template.c
endif
if ENABLE_NTOPNG
  NTOPNG_SOURCES = ntopng.c
endif
if ENABLE_NTOPNG_JSON
  NTOPNG_JSON_SOURCES = compat/ntopng-json.c
endif
softflowd_SOURCES = freelist.h log.h softflowd.h globals.h format.h netsock.h options.h sender.h flow.h stats.h expire.h packet.h capture.h control.h daemon_setup.h netflow.h ipfix.h ipfix_fields.h export.h export_common.h psamp.h\
	freelist.c softflowd.c format.c netsock.c options.c sender.c flow.c stats.c expire.c packet.c capture.c control.c daemon_setup.c log.c export_common.c $(EXPORT_SOURCES) $(STATIC_SOURCES) psamp.c\
	softflowd_collector.h softflowd_collector.c \
  $(COMMON)
EXTRA_softflowd_SOURCES = $(STATIC_SEPARATE_SOURCES) $(NTOPNG_SOURCES) $(NTOPNG_JSON_SOURCES)
softflowd_LDADD = $(STATIC_SEPARATE_OBJECTS) $(NTOPNG) $(NTOPNG_JSON) $(XXHASH_LIBS)
softflowd_DEPENDENCIES = $(STATIC_SEPARATE_OBJECTS) $(NTOPNG) $(NTOPNG_JSON)
softflowctl_SOURCES = softflowctl.c $(COMMON)
softflowd_collector_SOURCES = softflowd_collector.c softflowd_collector.h \
  collector_main.c
dist_man_MANS = softflowd.8 softflowctl.8
EXTRA_DIST = softflowd.spec softflowd.init softflowd.sysconfig README.md Doxyfile
