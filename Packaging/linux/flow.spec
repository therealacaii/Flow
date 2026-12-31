Name: @NAME@
Version: @VERSION@
Release: @RELEASE@
Summary: @SUMMARY@ (early test build)
License: @LICENSE@
AutoReqProv: no
Requires: @DEPS@
Conflicts: @CONFLICTS@
@EXTRA@

# Preserve upstream binaries byte-for-byte, also when the build host is foreign.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_filedigest_algorithm 8

%description
@DESCRIPTION@

%install
mkdir -p "%{buildroot}"
cp -a "%{_sourcedir}/payload/usr" "%{buildroot}/"

@SCRIPTS@

%files
%defattr(-,root,root,-)
@FILES@
%doc /usr/share/doc/%{name}
