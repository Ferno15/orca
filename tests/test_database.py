import pytest

from src.db.database import Database


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def test_add_project_and_get_projects(db):
    # add_project devuelve un id entero y get_projects devuelve el proyecto guardado
    project_id = db.add_project("Auditoría", "10.0.0.0/24")

    assert isinstance(project_id, int)
    assert project_id is not None

    projects = db.get_projects()
    assert len(projects) == 1
    assert projects[0]["id"] == project_id
    assert projects[0]["name"] == "Auditoría"
    assert projects[0]["target"] == "10.0.0.0/24"


def test_add_host_and_get_hosts(db):
    # get_hosts devuelve el host con su IP y los opcionales no pasados a None
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    host_id = db.add_host(project_id, "10.0.0.5")

    hosts = db.get_hosts(project_id)
    assert len(hosts) == 1
    host = hosts[0]
    assert host["id"] == host_id
    assert host["ip"] == "10.0.0.5"
    for field in ("hostname", "mac", "os", "status", "source"):
        assert host[field] is None


def test_add_port_and_get_ports(db):
    # get_ports devuelve el puerto con el mismo número y protocolo
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    host_id = db.add_host(project_id, "10.0.0.5")
    port_id = db.add_port(host_id, 22, protocol="tcp")

    ports = db.get_ports(host_id)
    assert len(ports) == 1
    assert ports[0]["id"] == port_id
    assert ports[0]["number"] == 22
    assert ports[0]["protocol"] == "tcp"


def test_add_service_and_get_services(db):
    # get_services devuelve el servicio con el mismo nombre y versión
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    host_id = db.add_host(project_id, "10.0.0.5")
    port_id = db.add_port(host_id, 22, protocol="tcp")
    service_id = db.add_service(port_id, name="ssh", version="8.9")

    services = db.get_services(port_id)
    assert len(services) == 1
    assert services[0]["id"] == service_id
    assert services[0]["name"] == "ssh"
    assert services[0]["version"] == "8.9"
