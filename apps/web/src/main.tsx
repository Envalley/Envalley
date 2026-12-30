import '@docouno/unica/styles.css';
import { createRoot } from 'react-dom/client';
import { ClientApp } from './ClientApp.js';
import { Client, takeInvitation } from './client.js';
import './style.css';

const client = new Client(takeInvitation());
window.addEventListener('hashchange', () => client.openInvitation(takeInvitation()));

const element = document.getElementById('root');
if (!element) {
  throw new Error('Missing application root.');
}
createRoot(element).render(<ClientApp client={client} />);
