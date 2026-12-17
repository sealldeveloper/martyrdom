# CMake package configuration for libmartyrdom (C ABI shared library)
if(NOT TARGET Martyrdom::martyrdom)
  get_filename_component(_martyrdom_prefix "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
  find_path(MARTYRDOM_INCLUDE_DIR
    NAMES martyrdom.h
    HINTS "${_martyrdom_prefix}/include"
    NO_DEFAULT_PATH
  )
  find_library(MARTYRDOM_LIBRARY
    NAMES martyrdom libmartyrdom
    HINTS "${_martyrdom_prefix}/lib"
    NO_DEFAULT_PATH
  )
  if(MARTYRDOM_INCLUDE_DIR AND MARTYRDOM_LIBRARY)
    add_library(Martyrdom::martyrdom SHARED IMPORTED)
    set_target_properties(Martyrdom::martyrdom PROPERTIES
      IMPORTED_LOCATION "${MARTYRDOM_LIBRARY}"
      INTERFACE_INCLUDE_DIRECTORIES "${MARTYRDOM_INCLUDE_DIR}"
    )
    set(Martyrdom_FOUND TRUE)
  else()
    set(Martyrdom_FOUND FALSE)
  endif()
  unset(_martyrdom_prefix)
endif()
