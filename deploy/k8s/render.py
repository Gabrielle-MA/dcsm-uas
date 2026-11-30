"""Emit a Kubernetes List (JSON, also accepted as YAML) for the DCSM lab."""
import argparse
import json
import re

NS = 'dcsm'
NODES = {'storage-a': 'dcsm-a', 'storage-b': 'dcsm-b', 'storage-c': 'dcsm-c',
         'gateway': 'dcsm-d', 'web': 'dcsm-d'}


def obj(api, kind, name, ns=NS, **body):
    return {'apiVersion': api, 'kind': kind,
            'metadata': {'name': name, **({'namespace': ns} if ns else {})}, **body}


def labels(name):
    return {'app.kubernetes.io/name': name}


def match(name):
    return {'matchLabels': labels(name)}


def namespace(name):
    return {'matchLabels': {'kubernetes.io/metadata.name': name}}


def ports(port, proto='TCP'):
    return [{'port': port, 'protocol': proto}]


def policy(name, kind, peers, port):
    direction = {'Ingress': 'from', 'Egress': 'to'}[kind]
    return obj('networking.k8s.io/v1', 'NetworkPolicy', f'{name}-{kind.lower()}',
               spec={'podSelector': match(name), 'policyTypes': [kind], kind.lower(): [
                   {direction: peers, 'ports': ports(port)}]})


def render(image):
    ns = obj('v1', 'Namespace', NS, ns=None)
    ns['metadata']['labels'] = {'pod-security.kubernetes.io/enforce': 'restricted'}
    yield ns
    yield obj('storage.k8s.io/v1', 'StorageClass', 'dcsm-local', ns=None,
              provisioner='kubernetes.io/no-provisioner', volumeBindingMode='WaitForFirstConsumer')
    yield obj('networking.k8s.io/v1', 'NetworkPolicy', 'default-deny',
              spec={'podSelector': {}, 'policyTypes': ['Ingress', 'Egress']})
    yield obj('networking.k8s.io/v1', 'NetworkPolicy', 'dns', spec={
        'podSelector': {}, 'policyTypes': ['Egress'], 'egress': [{
            'to': [{'namespaceSelector': namespace('kube-system'),
                    'podSelector': {'matchLabels': {'k8s-app': 'kube-dns'}}}],
            'ports': ports(53) + ports(53, 'UDP')}]})
    ingress_peer = {'namespaceSelector': namespace('ingress'), 'podSelector': match('traefik')}
    yield policy('web', 'Ingress', [ingress_peer], 8080)
    for upstream, downstream in [('web', 'gateway'), ('gateway', 'storage-a')]:
        yield policy(upstream, 'Egress', [{'podSelector': match(downstream)}], 8443)
        yield policy(downstream, 'Ingress', [{'podSelector': match(upstream)}], 8443)
    yield policy('storage-a', 'Egress', [{'podSelector': match(n)} for n in ('storage-b', 'storage-c')], 8443)
    for n in ('storage-b', 'storage-c'):
        yield policy(n, 'Ingress', [{'podSelector': match('storage-a')}], 8443)
    for name, node in NODES.items():
        component = 'storage' if name.startswith('storage-') else name
        web = name == 'web'
        tcp = 8080 if web else 8443
        yield obj('v1', 'ServiceAccount', name, automountServiceAccountToken=False)
        svc = {'selector': labels(name), 'ports': [{'name': 'http' if web else 'grpc', 'port': tcp}]}
        headless = component == 'storage'
        if headless:
            yield obj('v1', 'Service', name + '-pods', spec={**svc, 'clusterIP': 'None'})
        yield obj('v1', 'Service', name, spec=svc)
        volumes = [{'name': 'identity', 'secret': {'secretName': name + '-tls', 'defaultMode': 288}},
                   {'name': 'tmp', 'emptyDir': {'sizeLimit': '128Mi'}}]
        mounts = [{'name': 'identity', 'mountPath': '/tls', 'readOnly': True},
                  {'name': 'tmp', 'mountPath': '/tmp'}]
        if not web:
            pv = 'dcsm-' + name
            yield obj('v1', 'PersistentVolume', pv, ns=None, spec={
                'capacity': {'storage': '1Gi'}, 'accessModes': ['ReadWriteOnce'],
                'persistentVolumeReclaimPolicy': 'Retain', 'storageClassName': 'dcsm-local',
                'local': {'path': '/var/lib/dcsm/' + name},
                'claimRef': {'namespace': NS, 'name': name},
                'nodeAffinity': {'required': {'nodeSelectorTerms': [{'matchExpressions': [
                    {'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': [node]}]}]}}})
            yield obj('v1', 'PersistentVolumeClaim', name, spec={
                'accessModes': ['ReadWriteOnce'], 'storageClassName': 'dcsm-local',
                'volumeName': pv, 'resources': {'requests': {'storage': '1Gi'}}})
            volumes.append({'name': 'data', 'persistentVolumeClaim': {'claimName': name}})
            mounts.append({'name': 'data', 'mountPath': '/data'})
        env = {'FILE_LIMIT': '16777216', 'NODE': name}
        if name == 'storage-a':
            env['REPLICAS'] = 'storage-b:8443,storage-c:8443'
        if web:
            env['PUBLIC_ORIGIN'] = 'https://192.168.92.120'
        probe = {'httpGet': {'port': tcp, 'path': '/healthz'}} if web else {'tcpSocket': {'port': tcp}}
        pod = {'metadata': {'labels': labels(name)}, 'spec': {
            'nodeSelector': {'kubernetes.io/hostname': node},
            'securityContext': {'runAsNonRoot': True, 'runAsUser': 10001, 'runAsGroup': 10001,
                                'fsGroup': 10001, 'seccompProfile': {'type': 'RuntimeDefault'}},
            'serviceAccountName': name, 'automountServiceAccountToken': False, 'volumes': volumes,
            'containers': [{'name': name, 'image': image, 'imagePullPolicy': 'Never',
                            'command': ['python', '-m', f'app.{component}.main'],
                            'ports': [{'containerPort': tcp}], 'volumeMounts': mounts,
                            'env': [{'name': k, 'value': v} for k, v in env.items()],
                            'securityContext': {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True,
                                                'capabilities': {'drop': ['ALL']}},
                            'resources': {'requests': {'cpu': '50m', 'memory': '96Mi'},
                                          'limits': {'cpu': '600m', 'memory': '384Mi'}},
                            'startupProbe': {**probe, 'periodSeconds': 3, 'failureThreshold': 30},
                            'readinessProbe': {**probe, 'periodSeconds': 3},
                            'livenessProbe': {**probe, 'periodSeconds': 15}}]}}
        spec = {'replicas': 1, 'selector': match(name), 'template': pod}
        if headless:
            yield obj('apps/v1', 'StatefulSet', name, spec={**spec, 'serviceName': name + '-pods'})
        else:
            yield obj('apps/v1', 'Deployment', name, spec={**spec, 'strategy': {'type': 'Recreate'}})
    yield obj('traefik.io/v1alpha1', 'Middleware', 'upload-limit',
              spec={'buffering': {'maxRequestBodyBytes': 16777216 + 65536, 'memRequestBodyBytes': 1048576}})
    ingress = obj('networking.k8s.io/v1', 'Ingress', 'web', spec={
        'ingressClassName': 'traefik', 'tls': [{'secretName': 'browser-tls'}],
        'rules': [{'http': {'paths': [{'path': '/', 'pathType': 'Prefix',
                                      'backend': {'service': {'name': 'web', 'port': {'number': 8080}}}}]}}]})
    ingress['metadata']['annotations'] = {'traefik.ingress.kubernetes.io/router.entrypoints': 'websecure',
                                          'traefik.ingress.kubernetes.io/router.tls': 'true',
                                          'traefik.ingress.kubernetes.io/router.middlewares': 'dcsm-upload-limit@kubernetescrd'}
    yield ingress
    yield obj('traefik.io/v1alpha1', 'TLSStore', 'default',
              spec={'defaultCertificate': {'secretName': 'browser-tls'}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'localhost/dcsm:[a-zA-Z0-9_.-]+', args.image):
        parser.error('use a local, explicitly tagged image: localhost/dcsm:TAG')
    print(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': list(render(args.image))}, indent=2))


if __name__ == '__main__':
    main()
