import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import './styles.css';
import App from './App.jsx';
import { BASE } from './api.js';
import { AuthProvider } from './auth.jsx';
import Toaster from './components/Toast.jsx';
import { applyTheme, savedTheme } from './theme.js';

applyTheme(savedTheme());  // before the first paint, so the page never flashes the other theme

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter basename={BASE || '/'}>
      <AuthProvider>
        <App />
        <Toaster />
      </AuthProvider>
    </BrowserRouter>
  </React.StrictMode>,
);
