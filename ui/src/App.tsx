import React, { Suspense, lazy } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Center, Loader } from '@mantine/core';
import { LoginPage } from './pages/LoginPage';
import { EnrollPage } from './pages/EnrollPage';
import { ConsentPage } from './pages/ConsentPage';
import { RecoverPage } from './pages/RecoverPage';
import { AccountPage } from './pages/AccountPage';

// Lazy-load /about and /admin/* so regular /login requests stay minimal.
const AboutPage = lazy(() =>
  import('./pages/AboutPage').then((m) => ({ default: m.AboutPage })),
);
const AdminPage = lazy(() =>
  import('./pages/AdminPage').then((m) => ({ default: m.AdminPage })),
);
const AdminPrincipalDetailPage = lazy(() =>
  import('./pages/AdminPrincipalDetailPage').then((m) => ({ default: m.AdminPrincipalDetailPage })),
);

function Loading() {
  return (
    <Center h="100vh">
      <Loader aria-label="Loading" />
    </Center>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/account" replace />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/enroll" element={<EnrollPage />} />
      <Route path="/consent" element={<ConsentPage />} />
      <Route path="/recover" element={<RecoverPage />} />
      <Route
        path="/about"
        element={
          <Suspense fallback={<Loading />}>
            <AboutPage />
          </Suspense>
        }
      />
      <Route path="/account/*" element={<AccountPage />} />
      <Route
        path="/admin/principals/:id"
        element={
          <Suspense fallback={<Loading />}>
            <AdminPrincipalDetailPage />
          </Suspense>
        }
      />
      <Route
        path="/admin/*"
        element={
          <Suspense fallback={<Loading />}>
            <AdminPage />
          </Suspense>
        }
      />
    </Routes>
  );
}
