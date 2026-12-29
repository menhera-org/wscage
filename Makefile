.POSIX:
.PHONY: deb-source

# Unsigned Debian source package of the committed tree, in target/deb-source.
deb-source:
	sh debian/make-source.sh target/deb-source
