"""Pure CHKC selection contract. Consumes an observed capability inventory, never grants or executes.
Actual discovery, relevance and authorization must come from the existing orchestrator/ISA.
"""
from dataclasses import dataclass
import re
from scci import Integrity, sha

KINDS={'CONVERSATION','PROJECT','GITHUB','GIT'}
MODES={'AUTO','ALL_COMPATIBLE','CUSTOM','NONE'}
EFFECTS={'READ','WRITE','EXECUTE','SCHEDULE'}
def text(v):
 return isinstance(v,str) and bool(v.strip()) and v==v.strip() and len(v)<=512 and not any(ord(c)<32 for c in v) and v.upper() not in {'UNKNOWN','NONE','NULL','UNRESOLVED','NON_ETABLI'}
def names(v):
 if not isinstance(v,(tuple,list)) or not all(text(n) for n in v) or len(set(v))!=len(v):raise Integrity('invalid or duplicate selection')
 return set(v)
@dataclass(frozen=True)
class Scope:
 account:str
 kind:str
 identity:str
 def normalized(self):
  if not all(text(v) for v in (self.account,self.kind,self.identity)) or self.kind.upper() not in KINDS:raise Integrity('invalid concrete scope')
  i=self.identity
  if self.kind.upper()=='GITHUB':
   if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}',i) or i.split('/')[1] in ('.','..'):raise Integrity('invalid repository')
   i=i.lower()
  return (self.account,self.kind.upper(),i)
def stable_scope(s):
 if not isinstance(s,Scope):raise Integrity('concrete scope required')
 return sha(['chkc-scope-v1',s.normalized()])
@dataclass(frozen=True)
class Capability:
 id:str
 roles:tuple
 scopes:tuple
 dependencies:tuple=()
 effect:str='READ'
 permission:bool=False
 available:bool=False
 evidence:str=''
@dataclass(frozen=True)
class Config:
 scope:Scope
 mode:str='ALL_COMPATIBLE'
 include:tuple=()
 exclude:tuple=()
 required:tuple=()
 relevant:tuple=()
 allowed_effects:tuple=('READ',)
 scope_verified:bool=False
 read_only:bool=False

def plan(config,catalogue):
 if not isinstance(config,Config):raise Integrity('configuration required')
 sk=stable_scope(config.scope); kind=config.scope.normalized()[1]
 if config.mode not in MODES:raise Integrity('invalid selection mode')
 incl,excl,req,rel,eff=map(names,(config.include,config.exclude,config.required,config.relevant,config.allowed_effects))
 if not eff<=EFFECTS or (incl|req)&excl:raise Integrity('invalid or conflicting policy')
 if config.mode=='NONE' and (incl or req):raise Integrity('NONE conflicts with explicit selection')
 if config.mode=='CUSTOM' and rel:raise Integrity('CUSTOM conflicts with automatic relevance')
 if type(config.scope_verified) is not bool or type(config.read_only) is not bool:raise Integrity('invalid scope flags')
 by={}; reasons={}
 for c in catalogue:
  if not isinstance(c,Capability) or not text(c.id) or c.id in by:raise Integrity('duplicate or invalid capability')
  if c.effect not in EFFECTS or not names(c.roles)<=KINDS:raise Integrity('invalid observed capability')
  names(c.dependencies)
  if not isinstance(c.scopes,(list,tuple)):raise Integrity('invalid scope list')
  scopes={stable_scope(s) for s in c.scopes}
  if type(c.permission) is not bool or type(c.available) is not bool:raise Integrity('invalid capability flags')
  by[c.id]=c
  r=None
  if c.id in excl:r='EXCLUDED'
  elif not text(c.evidence):r='UNOBSERVED'
  elif not c.available:r='UNAVAILABLE'
  elif kind not in c.roles:r='KIND_MISMATCH'
  elif sk not in scopes:r='SCOPE_MISMATCH'
  elif c.effect not in eff:r='EFFECT_NOT_ALLOWED'
  elif config.read_only and c.effect!='READ':r='READ_ONLY'
  elif c.effect!='READ' and not config.scope_verified:r='SCOPE_NOT_VERIFIED'
  elif not c.permission:r='PERMISSION_NOT_VERIFIED'
  if r:reasons[c.id]=r
 targets={'ALL_COMPATIBLE':set(by),'AUTO':rel,'CUSTOM':incl,'NONE':set()}[config.mode]|req|incl
 required=req|incl
 selected=[]; done=set(); visiting=set()
 def visit(k):
  if k in done:return True
  if k in reasons:return False
  if k not in by:reasons[k]='NOT_DISCOVERED';return False
  if k in visiting:reasons[k]='DEPENDENCY_CYCLE';return False
  visiting.add(k)
  ok=True
  for d in sorted(by[k].dependencies):
   if not visit(d):ok=False
  visiting.remove(k)
  if not ok or k in reasons:
   reasons.setdefault(k,'DEPENDENCY_BLOCKED');return False
  selected.append(k);done.add(k);return True
 for k in sorted(targets):visit(k)
 # Drop dependencies selected solely for a blocked parent, unless independently requested.
 keep=set()
 def retain(k):
  if k not in done or k in keep:return
  keep.add(k)
  for d in by[k].dependencies:retain(d)
 for k in targets:retain(k)
 selected=[k for k in selected if k in keep]
 for k in by:
  if k not in keep:reasons.setdefault(k,'NOT_SELECTED')
 missing=sorted(required-set(selected))
 return {'scope_key':sk,'scope_kind':kind,'mode':config.mode,'selected':selected,'excluded':dict(sorted(reasons.items())),'required_missing':missing,'status':'BLOCKED_REQUIRED' if missing else 'PLAN_READY','executed':False,'remote_effects':False,'certified':False}

def parse_configuration(data, inventory):
 """Strict transport-neutral JSON parser; the resulting plan is not an authority."""
 if not isinstance(data,dict) or not isinstance(inventory,list):raise Integrity('configuration object and catalogue array required')
 if set(data)-{'scope','mode','include','exclude','required','relevant','allowed_effects','scope_verified','read_only'} or 'scope' not in data:raise Integrity('unknown configuration fields')
 def scope(v):
  if not isinstance(v,dict) or set(v)!={'account','kind','identity'}:raise Integrity('invalid scope object')
  return Scope(**v)
 cfg=Config(**(data|{'scope':scope(data['scope'])}))
 caps=[]
 for row in inventory:
  if not isinstance(row,dict) or set(row)-{'id','roles','scopes','dependencies','effect','permission','available','evidence'} or not {'id','roles','scopes'}<=set(row) or not isinstance(row['scopes'],list):raise Integrity('invalid catalogue row')
  caps.append(Capability(**(row|{'scopes':tuple(scope(s) for s in row['scopes'])})))
 return cfg,caps

def plan_for_target(declared, config, catalogue):
 """A plan can refer only to a concrete axis of the selected target."""
 if not isinstance(config,Config):raise Integrity('configuration required')
 account,kind,identity=config.scope.normalized()
 key={'CONVERSATION':'conversation','PROJECT':'project','GITHUB':'repository','GIT':'git_repository'}[kind]
 if account!=declared.get('account') or identity!=declared.get(key):raise Integrity('configuration scope does not match target')
 return plan(config,catalogue)
