import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import ReconGrid from './ReconGrid.jsx';
import './index.css';

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <ReconGrid />
  </StrictMode>,
);
