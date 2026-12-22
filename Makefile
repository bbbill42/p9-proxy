CXX ?= c++
CXXFLAGS ?= -O2 -Wall -Wextra -ggdb
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?=
LDLIBS += -lsqlite3 -lcrypto -lreadline

LOCALBASE ?= /usr/local
PACKAGE_CPPFLAGS != if [ "$$(uname -s)" = FreeBSD ]; then printf '%s\n' "-I$(LOCALBASE)/include"; fi
PACKAGE_LDFLAGS != if [ "$$(uname -s)" = FreeBSD ]; then printf '%s\n' "-L$(LOCALBASE)/lib"; fi
P9_CXXFLAGS = -std=c++17 -pthread
# SQLite is always available. Enable the server clients detected by pkg-config,
# or request an explicit set with DB_DRIVERS="mysql postgres" or "sqlite".
PKG_CONFIG ?= pkg-config
MYSQL_PKG != if $(PKG_CONFIG) --exists libmariadb 2>/dev/null; then echo libmariadb; else echo mysqlclient; fi
DB_AVAILABLE != if $(PKG_CONFIG) --exists $(MYSQL_PKG) 2>/dev/null; then echo mysql; fi; \
               if $(PKG_CONFIG) --exists libpq 2>/dev/null; then echo postgres; fi
DB_DRIVERS ?= $(DB_AVAILABLE)
DB_SELECTED != for driver in $(DB_DRIVERS); do if test "$$driver" != sqlite; then echo "$$driver"; fi; done
DB_OBJECTS != for driver in $(DB_SELECTED); do echo db-$$driver.o; done
DB_OPTIONS != for driver in $(DB_SELECTED); do echo -DP9_$$driver | tr 'a-z' 'A-Z'; done
DB_PACKAGES != for driver in $(DB_SELECTED); do case "$$driver" in mysql) echo $(MYSQL_PKG) ;; postgres) echo libpq ;; esac; done
DB_CFLAGS != if test -n "$(DB_PACKAGES)"; then $(PKG_CONFIG) --cflags $(DB_PACKAGES); fi
DB_LIBS != if test -n "$(DB_PACKAGES)"; then $(PKG_CONFIG) --libs $(DB_PACKAGES); fi
OBJECTS = p9-proxy.o p9.o cache.o db.o db-schema.o $(DB_OBJECTS) localfs.o bulk.o dirstamp.o console.o

all: p9-proxy

.PHONY: all install test clean check-db-flags

install: p9-proxy
	cp p9-proxy ~/bin/

test: p9-proxy
	python3 -m unittest discover -s tests -p 'test_*.py'

p9-proxy: $(OBJECTS)
	$(CXX) $(P9_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) $(PACKAGE_LDFLAGS) -o $@ $(OBJECTS) $(LDLIBS) $(DB_LIBS)

p9-proxy.o: p9-proxy.cpp p9.h cache.h db.h localfs.h fd.h bulk.h dirstamp.h console.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c p9-proxy.cpp

console.o: console.cpp console.h cache.h db.h p9.h dirstamp.h fd.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c console.cpp

p9.o: p9.cpp p9.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c p9.cpp

cache.o: cache.cpp cache.h db.h p9.h fd.h dirstamp.h console.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c cache.cpp

bulk.o: bulk.cpp bulk.h p9.h cache.h db.h dirstamp.h fd.h console.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c bulk.cpp

# Changing the build selection must also rebuild the driver dispatch code.
.db-flags: check-db-flags
	@printf '%s\n' "$(DB_OPTIONS) $(DB_CFLAGS) $(DB_LIBS)" > .db-flags.tmp
	@if cmp -s .db-flags .db-flags.tmp; then rm -f .db-flags.tmp; else mv .db-flags.tmp .db-flags; fi

db.o: db.cpp db.h Makefile .db-flags
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) $(DB_OPTIONS) -c db.cpp

db-schema.o: db-schema.cpp db.h fd.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c db-schema.cpp

db-mysql.o db-postgres.o: db.h .db-flags
db-mysql.o: db-mysql.cpp
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) $(DB_CFLAGS) -c db-mysql.cpp

db-postgres.o: db-postgres.cpp
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) $(DB_CFLAGS) -c db-postgres.cpp

localfs.o: localfs.cpp localfs.h cache.h db.h p9.h dirstamp.h fd.h console.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c localfs.cpp

dirstamp.o: dirstamp.cpp dirstamp.h p9.h
	$(CXX) $(CPPFLAGS) $(PACKAGE_CPPFLAGS) $(P9_CXXFLAGS) $(CXXFLAGS) -c dirstamp.cpp

clean:
	rm -f p9-proxy $(OBJECTS) db-mysql.o db-postgres.o .db-flags .db-flags.tmp
