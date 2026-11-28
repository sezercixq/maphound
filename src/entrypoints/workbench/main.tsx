import '../sidepanel/style.css';
import { render } from 'preact';
import { Workbench } from '@/ui/Workbench';

const root = document.getElementById('app');
if (root) render(<Workbench />, root);
