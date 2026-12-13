// Icons (batch 8): the Lucide set, one consistent line style. Our names map to Lucide's, so pages keep
// writing <Icon name="alerts" />. Icons go in the sidebar, on buttons and in fields, not in front of every line.
import {
  Activity, ArrowRight, ArrowUp, Bell, Calendar, Check, ChevronDown, ChevronRight, CircleAlert, Clock, Copy, Database,
  Download, Ellipsis, Eye, EyeOff, History, Inbox, KeyRound, LayoutDashboard, ListChecks, Lock, LockOpen, LogOut, Mail,
  Minus, Monitor, Moon, PanelLeft, Pencil, Play, Plus, RefreshCw, ScanEye, ScanSearch, Search, Send, Server, Settings,
  Shield, Sparkles, StickyNote, Sun, Trash2, TriangleAlert, User, X, Zap, ChevronLeft,
} from 'lucide-react';

const ICONS = {
  dashboard: LayoutDashboard, alerts: TriangleAlert, alert: CircleAlert, devices: Monitor, actions: Zap, database: Database,
  download: Download, back: ChevronLeft, play: Play, changelog: History, settings: Settings, mail: Mail, send: Send,
  lock: Lock, unlock: LockOpen, user: User, out: LogOut, copy: Copy, clock: Clock, key: KeyRound, rules: ListChecks,
  events: Activity, pulse: Activity, chevron: ChevronRight, down: ChevronDown, search: Search, check: Check, note: StickyNote,
  refresh: RefreshCw, minus: Minus, plus: Plus, panel: PanelLeft, x: X, shield: Shield, spark: Sparkles, eye: Eye,
  eyeOff: EyeOff, arrow: ArrowRight, dots: Ellipsis, scan: ScanSearch, up: ArrowUp, edit: Pencil, trash: Trash2,
  bell: Bell, calendar: Calendar, sun: Sun, moon: Moon, inbox: Inbox, server: Server, lens: ScanEye, sweeps: ScanSearch,
};

export default function Icon({ name, size = 16, color = 'currentColor', width = 1.75 }) {
  const C = ICONS[name] || CircleAlert;
  return <C size={size} color={color} strokeWidth={width} aria-hidden="true" focusable="false" />;
}
