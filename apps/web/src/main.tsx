import '@docouno/unica/styles.css';
import { createRoot } from 'react-dom/client';
import { ClientApp } from './ClientApp.js';
import './style.css';

const element = document.getElementById('root');
if (!element) {
  throw new Error('Missing application root.');
}
createRoot(element).render(<ClientApp />);
