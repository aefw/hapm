import LoginPage          from '../pages/login.f7';
import DashboardPage      from '../pages/dashboard.f7';

import NodesListPage      from '../pages/nodes/nodes-list.f7';
import NodesFormPage      from '../pages/nodes/nodes-form.f7';

import BackendsListPage   from '../pages/backends/backends-list.f7';
import BackendsFormPage   from '../pages/backends/backends-form.f7';

import UsersListPage      from '../pages/users/users-list.f7';
import UserlistPage       from '../pages/userlist/userlist.f7';

import DomainsListPage    from '../pages/domains/domains-list.f7';
import DomainsFormPage    from '../pages/domains/domains-form.f7';

import TcpListPage        from '../pages/tcp/tcp-list.f7';
import TcpFormPage        from '../pages/tcp/tcp-form.f7';

import SslListPage        from '../pages/ssl/ssl-list.f7';
import SslCreatePage      from '../pages/ssl/ssl-create.f7';
import SslDetailPage      from '../pages/ssl/ssl-detail.f7';

import DeploymentsPage    from '../pages/deployments/deployments-list.f7';
import ReplicationsPage   from '../pages/replications/replications-list.f7';
import RevisionsPage      from '../pages/revisions/revisions-list.f7';

import AuditPage          from '../pages/audit/audit-list.f7';
import SettingsPage       from '../pages/settings/settings.f7';
import ErrorPagesPage     from '../pages/settings/error-pages.f7';
import WAFPage            from '../pages/settings/waf.f7';
import LicensePage        from '../pages/settings/license.f7';

import NotFoundPage       from '../pages/404.f7';

import { getAccessToken } from '../utils/storage.js';

function authGuard({ resolve, reject }) {
  if (getAccessToken()) {
    resolve();
  } else {
    reject();
    // Pakai window.$app agar tidak bergantung pada `this` context yang bisa undefined di ES module
    setTimeout(() => {
      window.$app?.views?.main?.router?.navigate('/login', { clearPreviousHistory: true, reloadAll: true });
    }, 0);
  }
}

function guestGuard({ resolve, reject }) {
  if (!getAccessToken()) {
    resolve();
  } else {
    reject();
    setTimeout(() => {
      window.$app?.views?.main?.router?.navigate('/dashboard', { clearPreviousHistory: true, reloadAll: true });
    }, 0);
  }
}

var routes = [
  {
    path     : '/login',
    component: LoginPage,
    beforeEnter: [guestGuard],
  },
  {
    path     : '/',
    redirect : '/dashboard',
  },
  {
    path        : '/dashboard',
    component   : DashboardPage,
    beforeEnter : [authGuard],
  },

  // Nodes
  {
    path        : '/nodes',
    component   : NodesListPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/nodes/form',
    component   : NodesFormPage,
    beforeEnter : [authGuard],
  },

  // Backends
  {
    path        : '/backends',
    component   : BackendsListPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/backends/form',
    component   : BackendsFormPage,
    beforeEnter : [authGuard],
  },

  // HAPM Users (akses via Settings, superadmin only)
  {
    path        : '/users',
    component   : UsersListPage,
    beforeEnter : [authGuard],
  },

  // Domain Auth — Auth Users & Groups (HAProxy userlist)
  {
    path        : '/userlist',
    component   : UserlistPage,
    beforeEnter : [authGuard],
  },

  // Domains
  {
    path        : '/domains',
    component   : DomainsListPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/domains/form',
    component   : DomainsFormPage,
    beforeEnter : [authGuard],
  },

  // TCP Services
  {
    path        : '/tcp',
    component   : TcpListPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/tcp/form',
    component   : TcpFormPage,
    beforeEnter : [authGuard],
  },

  // SSL / CMC
  {
    path        : '/ssl',
    component   : SslListPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/ssl/create',
    component   : SslCreatePage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/ssl/:uuid',
    component   : SslDetailPage,
    beforeEnter : [authGuard],
  },

  // Operations
  {
    path        : '/deployments',
    component   : DeploymentsPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/replications',
    component   : ReplicationsPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/revisions',
    component   : RevisionsPage,
    beforeEnter : [authGuard],
  },

  // System
  {
    path        : '/audit',
    component   : AuditPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/settings',
    component   : SettingsPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/settings/error-pages',
    component   : ErrorPagesPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/settings/waf',
    component   : WAFPage,
    beforeEnter : [authGuard],
  },
  {
    path        : '/license',
    component   : LicensePage,
    beforeEnter : [authGuard],
  },

  // 404
  {
    path     : '(.*)',
    component: NotFoundPage,
  },
];

export default routes;
