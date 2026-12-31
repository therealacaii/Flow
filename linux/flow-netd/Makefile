CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
flags = -std=gnu11 -Wall -Wextra -Wformat=2 -Werror=format-security $(shell $(PKG_CONFIG) --cflags libsystemd)
libs = $(shell $(PKG_CONFIG) --libs libsystemd)

flow-netd: netd.c network.h watch.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(flags) -UFLOW_TEST netd.c $(LDFLAGS) $(libs) -o $@

tests/netd: netd.c network.h watch.h tests/stubs.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(flags) -DFLOW_TEST netd.c $(LDFLAGS) $(libs) -o $@

tests/client: tests/client.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(flags) -UNDEBUG $< $(LDFLAGS) $(libs) -o $@

.PHONY: install
install: flow-netd
	install -Dm755 flow-netd "$(DESTDIR)/usr/libexec/flow/flow-netd"
	install -Dm644 flow-netd.service "$(DESTDIR)/usr/lib/systemd/system/flow-netd.service"
	install -Dm644 org.flowvpn.Net1.service "$(DESTDIR)/usr/share/dbus-1/system-services/org.flowvpn.Net1.service"
	install -Dm644 org.flowvpn.Net1.conf "$(DESTDIR)/usr/share/dbus-1/system.d/org.flowvpn.Net1.conf"
	install -Dm644 org.flowvpn.Net1.policy "$(DESTDIR)/usr/share/polkit-1/actions/org.flowvpn.Net1.policy"
