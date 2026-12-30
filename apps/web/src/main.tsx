import '@docouno/unica/styles.css';
import { createRoot } from 'react-dom/client';
import { ClientApp } from './ClientApp.js';
import { Client, takeInvitation, watchInvitations } from './client.js';
import './style.css';

const client = new Client(takeInvitation());
watchInvitations(client);

const element = document.getElementById('root');
if (!element) {
  throw new Error('Missing application root.');
}
createRoot(element).render(<ClientApp client={client} />);
