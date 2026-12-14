import { useRef, useContext, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import gsap from 'gsap';
import { z } from 'zod';
import { Eye, EyeOff } from 'lucide-react';
import { ThemeContext } from './App';
import { getSupabaseClient } from './api/client';
import useLoginThreeScene from './hooks/useLoginThreeScene';
import './Login.css';

// 1. Strict Zod Schema
const loginSchema = z.object({
  email: z.string().trim().email("Invalid email address"),
  password: z.string().trim()
    .min(8, "Password must be at least 8 characters")
    .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
    .regex(/[0-9]/, "Password must contain at least one number")
    .regex(/[^A-Za-z0-9]/, "Password must contain at least one special character")
});

export default function Login({ mode = 'login' }: { mode?: 'login' | 'signup' }) {
  const isSignup = mode === 'signup';
  const navigate = useNavigate();
  const canvasRef = useRef(null);
  const containerRef = useRef(null);
  const { theme } = useContext(ThemeContext);
  
  const [role, setRole] = useState('Founder / CEO');
  const [firstName, setFirstName] = useState('');
  const [lastName, setLastName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [agreedTerms, setAgreedTerms] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [honeypot, setHoneypot] = useState(''); // Anti-bot field
  
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [isLocked, setIsLocked] = useState(false);
  const [lockoutTimer, setLockoutTimer] = useState(0);

  useLoginThreeScene(canvasRef, theme);

  useEffect(() => {
    // Reveal animation
    gsap.fromTo(containerRef.current, 
      { y: 50, opacity: 0 }, 
      { y: 0, opacity: 1, duration: 1.2, ease: 'power3.out' }
    );
    gsap.to(canvasRef.current, { opacity: 1, duration: 2, ease: "power2.inOut" });
  }, []);

  // Handle Lockout Timer
  useEffect(() => {
    let interval;
    if (isLocked && lockoutTimer > 0) {
      interval = setInterval(() => setLockoutTimer(prev => prev - 1), 1000);
    } else if (isLocked && lockoutTimer === 0) {
      setIsLocked(false);
      setFailedAttempts(0);
      setErrorMsg('');
    }
    return () => clearInterval(interval);
  }, [isLocked, lockoutTimer]);

  const handleSubmit = (e) => {
    e.preventDefault();
    if (isLocked) return;

    setErrorMsg('');

    // 2. Anti-Bot Honeypot check
    if (honeypot.length > 0) {
      // Silently reject without giving bot feedback
      setIsLoading(true);
      setTimeout(() => {
        setIsLoading(false);
        setEmail('');
        setPassword('');
      }, 2000);
      return;
    }

    // 3. Zod Payload Validation
    try {
      loginSchema.parse({ email, password });
    } catch (err) {
      if (err instanceof z.ZodError) {
        setErrorMsg(err.errors[0].message);
        return;
      }
    }

    if (isSignup) {
      if (!firstName.trim() || !lastName.trim()) {
        setErrorMsg('Please enter your first and last name.');
        return;
      }
      if (username.trim().length < 2) {
        setErrorMsg('Please enter a username.');
        return;
      }
      if (!agreedTerms) {
        setErrorMsg('Please agree to the Terms and Conditions.');
        return;
      }
    }

    setIsLoading(true);

    const supabase = getSupabaseClient();
    if (!supabase) {
      setErrorMsg('Supabase Auth is not configured in frontend/.env.');
      setIsLoading(false);
      return;
    }

    if (isSignup) {
      supabase.auth
        .signUp({
          email: email.trim(),
          password,
          options: {
            data: {
              role,
              first_name: firstName.trim(),
              last_name: lastName.trim(),
              username: username.trim(),
              full_name: `${firstName.trim()} ${lastName.trim()}`.trim(),
              plan_intent: 'free',
              must_change_password: false,
            },
            emailRedirectTo: `${window.location.origin}/onboarding`,
          },
        })
        .then(({ data, error }) => {
          if (error) {
            setErrorMsg(error.message);
            setIsLoading(false);
            return;
          }
          if (data.session) {
            navigate('/onboarding');
          } else {
            setErrorMsg('Check your email to confirm your account, then sign in.');
            setIsLoading(false);
          }
        })
        .catch(() => {
          setErrorMsg('Unable to create account. Please try again.');
          setIsLoading(false);
        });
      return;
    }

    supabase.auth
      .signInWithPassword({ email: email.trim(), password })
      .then(({ data, error }) => {
        if (error || !data?.user) {
          const newAttempts = failedAttempts + 1;
          setFailedAttempts(newAttempts);
          if (newAttempts >= 3) {
            setIsLocked(true);
            setLockoutTimer(30);
            setErrorMsg('Too many failed attempts. Account temporarily locked.');
          } else {
            setErrorMsg(error?.message || 'Invalid credentials. Please try again.');
          }
          setIsLoading(false);
          return;
        }

        if (data.user.user_metadata?.must_change_password) {
          navigate('/onboarding');
        } else {
          navigate('/dashboard');
        }
      })
      .catch(() => {
        setErrorMsg('Unable to sign in right now. Please try again.');
        setIsLoading(false);
      });
  };

  return (
    <div className="login-wrapper">
      <canvas ref={canvasRef} className="login-canvas" style={{ opacity: 0 }} />
      
      <div className="login-overlay">
        <a href={import.meta.env.DEV ? 'http://localhost:6001' : 'https://securiq.co'} className="login-back">← Back to Securiq</a>
        
        <div className="login-container" ref={containerRef}>
          <div className="login-header">
            <svg width="0" height="0" style={{ position: 'absolute' }}>
              <filter id="logo-filter-dark-login" colorInterpolationFilters="sRGB">
                <feColorMatrix type="matrix" values="
                  1 0 0 0 0
                  0 1 0 0 0
                  0 0 1 0 0
                  1 1 1 0 0
                " />
              </filter>
              <filter id="logo-filter-light-login" colorInterpolationFilters="sRGB">
                <feColorMatrix type="matrix" values="
                  1 0 0 0 0
                  0 1 0 0 0
                  0 0 1 0 0
                  1 1 1 0 0
                " result="nobg" />
                <feComponentTransfer in="nobg" result="inverted">
                  <feFuncR type="linear" slope="-1" intercept="1" />
                  <feFuncG type="linear" slope="-1" intercept="1" />
                  <feFuncB type="linear" slope="-1" intercept="1" />
                </feComponentTransfer>
                <feColorMatrix type="hueRotate" values="180" in="inverted" />
              </filter>
            </svg>
            <img 
              src="/logo.png" 
              alt="SECURIQ" 
              height="48" 
              style={{ 
                margin: '0 auto 1.25rem', 
                display: 'block',
                filter: theme === 'dark' ? 'invert(1) hue-rotate(180deg) brightness(1.08)' : 'none' 
              }} 
            />
            <h2>{isSignup ? 'Create your free account' : 'Access your dashboard'}</h2>
            <p>
              {isSignup
                ? 'Start with 1 AWS account and your 0–100 Securiq Score'
                : 'Sign in to view your security posture'}
            </p>
          </div>

          <form className={`login-form ${isSignup ? 'signup-form' : ''}`} onSubmit={handleSubmit}>
            {/* Honeypot field - visually hidden, inaccessible to screen readers */}
            <input 
              type="text" 
              name="company_website" 
              className="honeypot" 
              value={honeypot}
              onChange={(e) => setHoneypot(e.target.value)}
              tabIndex={-1}
              aria-hidden="true" 
              autoComplete="off"
            />

            {isSignup && (
              <>
                <div className="input-group">
                  <label htmlFor="role">Role</label>
                  <select
                    id="role"
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    disabled={isLoading || isLocked}
                  >
                    <option value="Founder / CEO">Founder / CEO</option>
                    <option value="CTO / VP Engineering">CTO / VP Engineering</option>
                    <option value="Software / DevOps Engineer">Software / DevOps Engineer</option>
                    <option value="Security Engineer">Security Engineer</option>
                    <option value="Product Designer">Product Designer</option>
                    <option value="Other">Other</option>
                  </select>
                </div>

                <div className="input-row-2">
                  <div className="input-group">
                    <label htmlFor="firstName">First name</label>
                    <input
                      type="text"
                      id="firstName"
                      placeholder="Jane"
                      value={firstName}
                      onChange={(e) => setFirstName(e.target.value)}
                      disabled={isLoading || isLocked}
                      required
                    />
                  </div>
                  <div className="input-group">
                    <label htmlFor="lastName">Last name</label>
                    <input
                      type="text"
                      id="lastName"
                      placeholder="Smith"
                      value={lastName}
                      onChange={(e) => setLastName(e.target.value)}
                      disabled={isLoading || isLocked}
                      required
                    />
                  </div>
                </div>

                <div className="input-group">
                  <label htmlFor="username">Username</label>
                  <input
                    type="text"
                    id="username"
                    placeholder="janesmith"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    disabled={isLoading || isLocked}
                    required
                  />
                </div>
              </>
            )}

            <div className="input-group">
              <label htmlFor="email">{isSignup ? 'Email address' : 'Work Email'}</label>
              <input 
                type="email" 
                id="email" 
                placeholder="engineer@company.com" 
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                disabled={isLoading || isLocked}
                required
              />
            </div>
            
            <div className="input-group relative-group">
              <label htmlFor="password">Password</label>
              <div className="password-wrapper">
                <input 
                  type={showPassword ? "text" : "password"} 
                  id="password" 
                  placeholder="••••••••" 
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={isLoading || isLocked}
                  required
                />
                <button 
                  type="button" 
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  disabled={isLoading || isLocked}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            {isSignup ? (
              <div className="form-actions">
                <label className="remember-me">
                  <input
                    type="checkbox"
                    checked={agreedTerms}
                    onChange={(e) => setAgreedTerms(e.target.checked)}
                    disabled={isLoading}
                  />
                  <span>I agree to the Terms and Conditions</span>
                </label>
              </div>
            ) : (
              <div className="form-actions">
                <label className="remember-me">
                  <input type="checkbox" disabled={isLoading || isLocked} /> Remember me
                </label>
                <a href="#" className="forgot-password">Forgot password?</a>
              </div>
            )}

            {errorMsg && (
              <div className="error-alert" role="alert" aria-live="assertive">
                {errorMsg}
                {isLocked && <span> ({lockoutTimer}s)</span>}
              </div>
            )}

            <button 
              type="submit" 
              className="login-btn" 
              disabled={isLoading || isLocked} 
              style={{ opacity: (isLoading || isLocked) ? 0.7 : 1 }}
            >
              {isLocked
                ? `Locked (${lockoutTimer}s)`
                : isLoading
                  ? isSignup
                    ? 'Creating account...'
                    : 'Authenticating...'
                  : isSignup
                    ? 'Create Free Account'
                    : 'Sign In'}
            </button>
          </form>

          <div className="login-footer">
            {isSignup ? (
              <>
                Already have an account? <Link to="/login">Sign in</Link>
              </>
            ) : (
              <>
                Don&apos;t have an account? <Link to="/signup">Create free account</Link>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
