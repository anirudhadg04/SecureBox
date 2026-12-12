import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';
import { applyAppearance, loadAppearance } from './ui/appearance';

// Apply the saved (allowlisted) appearance before first paint to avoid a theme flash.
applyAppearance(loadAppearance());

const rootElement = document.getElementById('root');

if (rootElement) {
  ReactDOM.createRoot(rootElement).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
}
