
libdir = get_option('prefix') / get_option('libdir')

sprkl_gst_deps = [dependency('gstreamer-1.0')]
sprkl_gst_lib = shared_library(
  'gstsprkl-1.0',
  ['sprklcapsmeta.cpp'],
  dependencies: sprkl_gst_deps,
  install_dir: libdir,
  install: true,
)

install_headers('sprkl/sprklcapsmeta.h', 'sprkl/sprklgst.h', subdir: 'sprkl')

pkg = import('pkgconfig')

pkg.generate(
  sprkl_gst_lib,
  description: 'Sparkle-CDM GStreamer library',
  name: 'sprkl-gst-1.0',
  filebase: 'sprkl-gst-1.0',
  requires: 'gstreamer-1.0',
  subdirs: ['sprkl'],
  install_dir: libdir / 'pkgconfig',
)

libsinc = include_directories('.')
sprkl_gst_dep = declare_dependency(
  link_with: sprkl_gst_lib,
  include_directories: [libsinc],
  dependencies: sprkl_gst_deps,
)

meson.override_dependency('sprkl-gst-1.0', sprkl_gst_dep)

sprkl_gst_plugin_deps = [
  dependency('gstreamer-1.0'),
  dependency('gstreamer-base-1.0'),
  dependency('uuid'),
  sparkle_cdm_dep,
  sprkl_gst_dep,
]

sprkl_gst_plugin = shared_library(
  'gstsprkl',
  ['decryptor.cpp', 'plugin.cpp'],
  dependencies: sprkl_gst_plugin_deps,
  install_dir: libdir / 'gstreamer-1.0',
  install: true,
)
