FROM sharelatex/sharelatex:6.3.4@sha256:8fe42ff1991cb0cd5a3750171d2c568f78cd8c75f60eba1279e5ddf6fd427271
LABEL maintainer="Simon Haller-Seeber"
LABEL version="6.3.4"

ARG collab_text
ARG login_text
ARG admin_is_sysadmin
ARG TEXLIVE_REPOSITORY=https://mirror.ox.ac.uk/sites/ctan.org/systems/texlive/tlnet
ARG ENABLE_SHELL_ESCAPE=false

WORKDIR /overleaf/services/web

# Keep the LDAP adapter and npm dependencies outside Overleaf's Yarn PnP
# workspace. Import the adapter by absolute path; leave PnP enabled.
COPY ldap-deps.cjs /opt/ldap-overleaf-deps/ldap-deps.cjs
RUN npm install --prefix /opt/ldap-overleaf-deps --omit=dev --no-audit --no-fund --save-exact ldap-escape ldapts@3.2.4 && \
    node --input-type=module -e 'import { Client, ldapEscape } from "/opt/ldap-overleaf-deps/ldap-deps.cjs"; if (typeof Client !== "function" || typeof ldapEscape.filter !== "function" || typeof ldapEscape.dn !== "function") throw new Error("LDAP dependencies unavailable")' && \
    apt-get update && \
    apt-get -y install libxml-libxslt-perl cpanminus libbtparse2 python3-pygments && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

RUN tlmgr option repository "${TEXLIVE_REPOSITORY}" && \
    tlmgr update --self --all && \
    tlmgr install scheme-full && \
    tlmgr path add

# The repository retains historical .js filenames for patch compatibility.
# The installed modules use the native 6.3.4 .mjs paths.
COPY sharelatex/AuthenticationManager.js    /overleaf/services/web/app/src/Features/Authentication/AuthenticationManager.mjs
COPY sharelatex/AuthenticationController.js /overleaf/services/web/app/src/Features/Authentication/AuthenticationController.mjs
COPY sharelatex/ContactController.js        /overleaf/services/web/app/src/Features/Contacts/ContactController.mjs
COPY sharelatex/ProjectEditorHandler.js     /overleaf/services/web/app/src/Features/Project/ProjectEditorHandler.mjs
COPY sharelatex/TrackChangesController.js   /overleaf/services/web/app/src/Features/TrackChanges/TrackChangesController.mjs
COPY sharelatex/router.js                   /overleaf/services/web/app/src/router.mjs

RUN for file in app/src/Features/Authentication/AuthenticationManager.mjs \
      app/src/Features/Authentication/AuthenticationController.mjs \
      app/src/Features/Contacts/ContactController.mjs \
      app/src/Features/Project/ProjectEditorHandler.mjs \
      app/src/Features/TrackChanges/TrackChangesController.mjs \
      app/src/router.mjs; do node --check "$file" || exit 1; done

COPY sharelatex/login.pug       /overleaf/services/web/app/views/user/login.pug
COPY sharelatex/admin-index.pug /overleaf/services/web/app/views/admin/index.pug
COPY sharelatex/admin-sysadmin.pug /tmp/admin-sysadmin.pug

RUN sed -i "s/email@example.com/${login_text:-user}/g" app/views/user/login.pug && \
    if [ "${admin_is_sysadmin}" = "true" ]; then cp /tmp/admin-sysadmin.pug app/views/admin/index.pug; fi && \
    rm /tmp/admin-sysadmin.pug && \
    if [ "${ENABLE_SHELL_ESCAPE}" = "true" ]; then \
      sed -i "s%'-synctex=1',%'-synctex=1', '-shell-escape',%g" /overleaf/services/clsi/app/js/LatexRunner.js && \
      grep -q -- "'-shell-escape'" /overleaf/services/clsi/app/js/LatexRunner.js; \
    fi
